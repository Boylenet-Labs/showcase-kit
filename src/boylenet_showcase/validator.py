"""Fail-closed receipt schema, math, provenance, caveat, and OPSEC validators.

Supports three Boylenet public receipt families with zero runtime dependencies:
  1. ``boylenet.silicon.e35.magic_int8_2xocc_32k_ablation.v1`` (Turing SM75 E35
     measured raw-vs-clock-adjusted tables with explicit caveat enforcement)
  2. ``boylenet.outrigger.receipt/1`` (Outrigger fork-and-validate round-trip
     diff inspection, sandbox isolation, and canonical seal receipts)
  3. ``boylenet.ecosystem.receipt.v1`` (normalized ecosystem receipts with
     silicon-vs-wall power provenance enforcement)

Never relies on ``assert`` for validation so checks remain intact under ``-O``.
"""

from __future__ import annotations

import math
import re
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Final, Literal, TypeGuard

from .canonical import (
    MAX_JSON_DEPTH,
    SHA256_HEX_LEN,
    StrictJsonError,
    _check_depth_iterative,
    is_lower_hex,
    load_json_file_strict,
    verify_receipt_digest,
)
from .opsec import OpsecFinding, scan_json_opsec

E35_SCHEMA_VERSION: Final[str] = "boylenet.silicon.e35.magic_int8_2xocc_32k_ablation.v1"
OUTRIGGER_SCHEMA: Final[str] = "boylenet.outrigger.receipt/1"
ECOSYSTEM_RECEIPT_SCHEMA: Final[str] = "boylenet.ecosystem.receipt.v1"

CLOCK_CONSERVATIVE_TOLERANCE_MHZ: Final[float] = 5.0
COSINE_SIMILARITY_FLOOR: Final[float] = 0.99
MAX_ABS_ERR_CEILING: Final[float] = 0.05

_ISO_UTC_RE: Final[re.Pattern[str]] = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_REPO_SLUG_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
_FORBIDDEN_CI_PREFIXES: Final[tuple[str, ...]] = (
    ".github/workflows",
    ".github/actions",
    ".github/scripts",
)
_SECRET_ENV_KEY_RE: Final[re.Pattern[str]] = re.compile(
    r"(?i)(?:token|secret|password|passwd|api_key|private_key|cookie|bearer|credential|auth_key)"
)

_SILICON_METERS: Final[frozenset[str]] = frozenset({"rapl_pkg", "rapl_psys", "nvml_board"})
_WALL_METERS: Final[frozenset[str]] = frozenset(
    {"wall_ups", "pdu_outlet", "redfish_psu", "external_wall_meter"}
)

_E35_REQUIRED_KEYS: Final[frozenset[str]] = frozenset(
    {
        "schema_version",
        "experiment_id",
        "executed_utc",
        "nvcc_compile_s",
        "positive_controls",
        "hardware",
        "model_config",
        "simulation_only",
        "fleet_watt_credit_w",
        "attn_only_ablation",
        "full_layer_results",
        "receipt_sha256",
    }
)
_E35_ALLOWED_KEYS: Final[frozenset[str]] = _E35_REQUIRED_KEYS | frozenset(
    {"synthetic", "caveats", "power_provenance", "notes"}
)

_OUTRIGGER_REQUIRED_KEYS: Final[frozenset[str]] = frozenset(
    {
        "schema",
        "created_at",
        "task_id",
        "repo",
        "source",
        "pinned_base_sha",
        "candidate_sha",
        "lease_epoch",
        "acceptance_tests_sha256",
        "inspection",
        "acceptance_paths_changed",
        "sandbox",
        "env_keys",
        "tests",
        "verdict",
        "reason",
        "elapsed_s",
        "validator_cpu_s",
        "baseline_local_cpu_s",
        "savings_basis",
        "estimated_local_cpu_s_saved",
        "seal_sha256",
    }
)
_OUTRIGGER_ALLOWED_KEYS: Final[frozenset[str]] = _OUTRIGGER_REQUIRED_KEYS | frozenset(
    {"synthetic", "caveats", "notes", "fork_ref", "external_references"}
)

_ECOSYSTEM_REQUIRED_KEYS: Final[frozenset[str]] = frozenset(
    {
        "schema_version",
        "receipt_id",
        "producer",
        "workload_id",
        "source_schema",
        "schema_generation",
        "legacy_adapted",
        "status",
        "synthetic",
        "execution_mode",
        "timestamp_utc",
        "metrics",
        "power_provenance",
        "payload_sha256",
        "notes",
    }
)


@dataclass(frozen=True, slots=True)
class ValidationIssue:
    """Single validation error or enforced scientific-honesty caveat."""

    severity: Literal["ERROR", "CAVEAT"]
    code: str
    field: str
    message: str


@dataclass(frozen=True, slots=True)
class ValidationResult:
    """Structured fail-closed verification result for a single receipt."""

    ok: bool
    schema: str
    receipt_id: str
    digest_field: str
    digest_sha256: str
    synthetic: bool
    errors: tuple[ValidationIssue, ...]
    caveats: tuple[ValidationIssue, ...]
    opsec_findings: tuple[OpsecFinding, ...]
    summary: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        """Serialize validation result into a strict JSON-compatible dict."""
        return {
            "ok": self.ok,
            "schema": self.schema,
            "receipt_id": self.receipt_id,
            "digest_field": self.digest_field,
            "digest_sha256": self.digest_sha256,
            "synthetic": self.synthetic,
            "error_count": len(self.errors),
            "caveat_count": len(self.caveats),
            "opsec_finding_count": len(self.opsec_findings),
            "errors": [asdict(item) for item in self.errors],
            "caveats": [asdict(item) for item in self.caveats],
            "opsec_findings": [asdict(item) for item in self.opsec_findings],
            "summary": self.summary,
        }


def _is_real_int(value: Any) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_number(value: Any) -> TypeGuard[int | float]:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        try:
            return math.isfinite(float(value))
        except OverflowError:
            return False
    if isinstance(value, float):
        return math.isfinite(value)
    return False


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_iso_utc(value: Any) -> bool:
    if not isinstance(value, str) or not _ISO_UTC_RE.fullmatch(value):
        return False
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return False
    return True


def _approx_equal(
    actual: float, expected: float, *, rel_tol: float = 0.005, abs_tol: float = 0.01
) -> bool:
    if not (math.isfinite(actual) and math.isfinite(expected)):
        return False
    return abs(actual - expected) <= max(abs_tol, rel_tol * abs(expected))


def _compute_clock_delta_pct(baseline_mhz: float, candidate_mhz: float) -> float | None:
    """Return rounded clock delta percent if finite, or None on overflow/non-finite input."""
    if not (
        math.isfinite(baseline_mhz)
        and math.isfinite(candidate_mhz)
        and baseline_mhz > 0.0
        and candidate_mhz > 0.0
    ):
        return None
    try:
        delta_ratio = (candidate_mhz - baseline_mhz) / baseline_mhz
        if not math.isfinite(delta_ratio):
            return None
        pct = delta_ratio * 100.0
        if not math.isfinite(pct):
            return None
        rounded = round(pct, 2)
        if not math.isfinite(rounded):
            return None
        return rounded
    except (OverflowError, ZeroDivisionError, ValueError):
        return None


def _enforce_finite_summary(summary: dict[str, Any], errors: list[ValidationIssue]) -> None:
    """Replace any non-finite float inside summary with None and record an error."""

    def _walk(node: Any, path: str) -> Any:
        if isinstance(node, float):
            if not math.isfinite(node):
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "non_finite_metric",
                        path,
                        "computed summary metric must be finite (overflow/underflow/NaN)",
                    )
                )
                return None
            return node
        if isinstance(node, list):
            for idx, item in enumerate(node):
                updated = _walk(item, f"{path}[{idx}]")
                if updated is not item:
                    node[idx] = updated
            return node
        if isinstance(node, dict):
            for key, value in list(node.items()):
                child_path = f"{path}.{key}" if path else key
                updated = _walk(value, child_path)
                if updated is not value:
                    node[key] = updated
            return node
        return node

    _walk(summary, "summary")


def _check_power_provenance_list(
    provenance: Any,
    errors: list[ValidationIssue],
    *,
    field_prefix: str = "power_provenance",
) -> None:
    if not isinstance(provenance, list):
        errors.append(
            ValidationIssue("ERROR", "invalid_type", field_prefix, "must be a JSON array")
        )
        return
    for idx, entry in enumerate(provenance):
        fp = f"{field_prefix}[{idx}]"
        if not isinstance(entry, dict):
            errors.append(ValidationIssue("ERROR", "invalid_type", fp, "must be a JSON object"))
            continue
        meter = entry.get("meter_source")
        pclass = entry.get("provenance_class")
        includes_wall = entry.get("includes_wall_overhead")
        if isinstance(meter, str) and meter in _SILICON_METERS:
            if pclass != "silicon":
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "power_provenance_mismatch",
                        f"{fp}.provenance_class",
                        f"silicon meter {meter!r} must declare provenance_class='silicon'",
                    )
                )
            if includes_wall is not False:
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "silicon_wall_overhead_violation",
                        f"{fp}.includes_wall_overhead",
                        f"silicon meter {meter!r} must have includes_wall_overhead=false",
                    )
                )
        elif isinstance(meter, str) and meter in _WALL_METERS:
            if pclass != "wall":
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "power_provenance_mismatch",
                        f"{fp}.provenance_class",
                        f"wall meter {meter!r} must declare provenance_class='wall'",
                    )
                )
            if includes_wall is not True:
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "wall_overhead_violation",
                        f"{fp}.includes_wall_overhead",
                        f"wall meter {meter!r} must have includes_wall_overhead=true",
                    )
                )
        else:
            errors.append(
                ValidationIssue(
                    "ERROR",
                    "unknown_meter_source",
                    f"{fp}.meter_source",
                    f"unsupported meter_source {meter!r}",
                )
            )

        for num_field in ("power_w", "energy_j", "duration_s"):
            val = entry.get(num_field)
            if val is not None and (not _is_finite_number(val) or float(val) < 0.0):
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "invalid_numeric",
                        f"{fp}.{num_field}",
                        f"{num_field} must be null or a finite non-negative number",
                    )
                )


def _scan_receipt_opsec(receipt: dict[str, Any], rel_path: str) -> tuple[OpsecFinding, ...]:
    return tuple(scan_json_opsec(receipt, rel_path=rel_path, max_depth=MAX_JSON_DEPTH))


def _check_safe_relative_path(raw_path: Any) -> str | None:
    if not _is_non_empty_str(raw_path):
        return "path must be a non-empty string"
    text = str(raw_path)
    if "\x00" in text:
        return "path contains NUL byte"
    if text.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", text):
        return "path must be repository-relative, not absolute"
    parts = text.replace("\\", "/").split("/")
    if any(part in {"..", ""} for part in parts):
        return "path contains traversal ('..') or empty segment"
    return None


def validate_e35_receipt(
    receipt: dict[str, Any],
    *,
    source_name: str = "<memory>",
    require_caveats: bool = True,
) -> ValidationResult:
    """Validate a Turing SM75 E35 benchmark receipt with raw-vs-clock-adjusted checks."""
    errors: list[ValidationIssue] = []
    caveats: list[ValidationIssue] = []

    missing = sorted(_E35_REQUIRED_KEYS - set(receipt.keys()))
    for key in missing:
        errors.append(
            ValidationIssue("ERROR", "missing_field", key, f"required key {key!r} absent")
        )

    extra = sorted(set(receipt.keys()) - _E35_ALLOWED_KEYS)
    for key in extra:
        errors.append(
            ValidationIssue("ERROR", "unexpected_field", key, f"unexpected key {key!r} disallowed")
        )

    if receipt.get("schema_version") != E35_SCHEMA_VERSION:
        errors.append(
            ValidationIssue(
                "ERROR",
                "schema_mismatch",
                "schema_version",
                f"expected {E35_SCHEMA_VERSION!r}",
            )
        )

    experiment_id = receipt.get("experiment_id")
    if not _is_non_empty_str(experiment_id):
        errors.append(
            ValidationIssue("ERROR", "invalid_field", "experiment_id", "must be non-empty string")
        )

    if not _is_iso_utc(receipt.get("executed_utc")):
        errors.append(
            ValidationIssue(
                "ERROR",
                "invalid_timestamp",
                "executed_utc",
                "must be ISO-8601 UTC YYYY-MM-DDTHH:MM:SSZ",
            )
        )

    nvcc_s = receipt.get("nvcc_compile_s")
    if not _is_finite_number(nvcc_s) or float(nvcc_s) < 0.0:
        errors.append(
            ValidationIssue(
                "ERROR",
                "invalid_numeric",
                "nvcc_compile_s",
                "must be a finite non-negative number",
            )
        )

    sim_only = receipt.get("simulation_only")
    if not isinstance(sim_only, bool):
        errors.append(
            ValidationIssue("ERROR", "invalid_type", "simulation_only", "must be a boolean")
        )

    synthetic_raw = receipt.get("synthetic", False)
    if not isinstance(synthetic_raw, bool):
        errors.append(ValidationIssue("ERROR", "invalid_type", "synthetic", "must be a boolean"))
        synthetic = False
    else:
        synthetic = synthetic_raw

    watt_credit = receipt.get("fleet_watt_credit_w")
    if not _is_finite_number(watt_credit) or float(watt_credit) != 0.0:
        errors.append(
            ValidationIssue(
                "ERROR",
                "speculative_watt_credit_forbidden",
                "fleet_watt_credit_w",
                "fleet_watt_credit_w must equal 0.0 (zero speculative power credit)",
            )
        )

    # Hardware validation
    hw = receipt.get("hardware")
    gpu_name = ""
    compute_cap: list[int] = []
    if not isinstance(hw, dict):
        errors.append(ValidationIssue("ERROR", "invalid_type", "hardware", "must be a JSON object"))
    else:
        hw_required = {
            "gpu_name",
            "compute_capability",
            "torch_version",
            "triton_version",
            "cuda_version",
        }
        for key in sorted(hw_required - set(hw.keys())):
            errors.append(
                ValidationIssue(
                    "ERROR", "missing_field", f"hardware.{key}", "required hardware key"
                )
            )
        for key in sorted(set(hw.keys()) - hw_required):
            errors.append(
                ValidationIssue("ERROR", "unexpected_field", f"hardware.{key}", "unexpected key")
            )
        for str_key in ("gpu_name", "torch_version", "triton_version", "cuda_version"):
            if not _is_non_empty_str(hw.get(str_key)):
                errors.append(
                    ValidationIssue(
                        "ERROR", "invalid_field", f"hardware.{str_key}", "non-empty str"
                    )
                )
        gpu_name = str(hw.get("gpu_name", ""))
        cc = hw.get("compute_capability")
        if (
            not isinstance(cc, list)
            or len(cc) != 2
            or not _is_real_int(cc[0])
            or not _is_real_int(cc[1])
            or cc[0] <= 0
            or cc[1] < 0
        ):
            errors.append(
                ValidationIssue(
                    "ERROR",
                    "invalid_compute_capability",
                    "hardware.compute_capability",
                    "must be a 2-element list of positive/non-negative integers [major, minor]",
                )
            )
        else:
            compute_cap = [int(cc[0]), int(cc[1])]
            gpu_l = gpu_name.lower()
            exp_l = str(experiment_id or "").lower()
            if (
                "t4" in gpu_l or "turing" in gpu_l or "sm75" in exp_l or "e35" in exp_l
            ) and compute_cap != [7, 5]:
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "compute_capability_mismatch",
                        "hardware.compute_capability",
                        f"Turing SM75 E35 receipt must declare compute_capability [7, 5], "
                        f"got {compute_cap}",
                    )
                )

    # Model config validation
    mc = receipt.get("model_config")
    declared_seq_len: int | None = None
    if not isinstance(mc, dict):
        errors.append(
            ValidationIssue("ERROR", "invalid_type", "model_config", "must be a JSON object")
        )
    else:
        mc_required = {"arch", "d_model", "h_q", "h_kv", "head_dim", "d_ff", "seq_len"}
        for key in sorted(mc_required - set(mc.keys())):
            errors.append(
                ValidationIssue("ERROR", "missing_field", f"model_config.{key}", "required key")
            )
        for key in sorted(set(mc.keys()) - mc_required):
            errors.append(
                ValidationIssue(
                    "ERROR", "unexpected_field", f"model_config.{key}", "unexpected key"
                )
            )
        if not _is_non_empty_str(mc.get("arch")):
            errors.append(
                ValidationIssue("ERROR", "invalid_field", "model_config.arch", "non-empty str")
            )
        int_fields_ok = True
        for int_key in ("d_model", "h_q", "h_kv", "head_dim", "d_ff", "seq_len"):
            val = mc.get(int_key)
            if not _is_real_int(val) or int(val) <= 0:
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "invalid_positive_int",
                        f"model_config.{int_key}",
                        "must be a positive integer",
                    )
                )
                int_fields_ok = False
        if int_fields_ok:
            d_model = int(mc["d_model"])
            h_q = int(mc["h_q"])
            h_kv = int(mc["h_kv"])
            head_dim = int(mc["head_dim"])
            declared_seq_len = int(mc["seq_len"])
            if h_q % h_kv != 0:
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "gqa_ratio_invalid",
                        "model_config.h_q",
                        f"h_q ({h_q}) must be divisible by h_kv ({h_kv})",
                    )
                )
            if d_model != h_q * head_dim:
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "d_model_mismatch",
                        "model_config.d_model",
                        f"d_model ({d_model}) must equal h_q * head_dim ({h_q * head_dim})",
                    )
                )

    # Positive controls validation
    pc = receipt.get("positive_controls")
    min_cosine: float | None = None
    max_abs_err: float | None = None
    if not isinstance(pc, dict) or not pc:
        errors.append(
            ValidationIssue(
                "ERROR",
                "missing_positive_controls",
                "positive_controls",
                "positive_controls must be a non-empty JSON object",
            )
        )
    else:
        has_cos = False
        for key, val in pc.items():
            if not _is_finite_number(val):
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "invalid_positive_control",
                        f"positive_controls.{key}",
                        "value must be a finite number",
                    )
                )
                continue
            fval = float(val)
            key_l = key.lower()
            if key_l.endswith("_cos") or "cosine" in key_l:
                has_cos = True
                min_cosine = fval if min_cosine is None else min(min_cosine, fval)
                if not (-1.0 <= fval <= 1.0):
                    errors.append(
                        ValidationIssue(
                            "ERROR",
                            "cosine_out_of_range",
                            f"positive_controls.{key}",
                            f"cosine similarity {fval} outside [-1.0, 1.0]",
                        )
                    )
                elif fval < COSINE_SIMILARITY_FLOOR:
                    errors.append(
                        ValidationIssue(
                            "ERROR",
                            "cosine_below_floor",
                            f"positive_controls.{key}",
                            f"cosine similarity {fval:.6f} below floor {COSINE_SIMILARITY_FLOOR}",
                        )
                    )
            elif "max_abs_err" in key_l:
                max_abs_err = fval if max_abs_err is None else max(max_abs_err, fval)
                if fval < 0.0 or fval > MAX_ABS_ERR_CEILING:
                    errors.append(
                        ValidationIssue(
                            "ERROR",
                            "abs_err_out_of_bounds",
                            f"positive_controls.{key}",
                            f"max_abs_err {fval} outside [0.0, {MAX_ABS_ERR_CEILING}]",
                        )
                    )
        if not has_cos:
            errors.append(
                ValidationIssue(
                    "ERROR",
                    "missing_cosine_control",
                    "positive_controls",
                    "positive_controls must include at least one cosine similarity (*_cos) check",
                )
            )

    if "power_provenance" in receipt:
        _check_power_provenance_list(receipt["power_provenance"], errors)

    # Attention-only ablation table validation
    attn_rows = receipt.get("attn_only_ablation")
    any_non_conservative_clock = False
    any_regression = False
    any_clock_reversal = False
    attn_summary_rows: list[dict[str, Any]] = []

    if not isinstance(attn_rows, list) or not attn_rows:
        errors.append(
            ValidationIssue(
                "ERROR",
                "invalid_table",
                "attn_only_ablation",
                "must be a non-empty array of ablation rows",
            )
        )
    else:
        seen_m: list[int] = []
        req_attn = {
            "M_draft_tokens",
            "attn_kernel",
            "sdpa_fp16_ms",
            "ours_int8kv_ms",
            "raw_speedup_x",
            "clock_adj_speedup_x",
            "sdpa_sm_mhz",
            "ours_sm_mhz",
            "eff_kv_bw_gb_s",
        }
        for idx, row in enumerate(attn_rows):
            rp = f"attn_only_ablation[{idx}]"
            if not isinstance(row, dict):
                errors.append(ValidationIssue("ERROR", "invalid_type", rp, "row must be an object"))
                continue
            for key in sorted(req_attn - set(row.keys())):
                errors.append(ValidationIssue("ERROR", "missing_field", f"{rp}.{key}", "missing"))
            for key in sorted(set(row.keys()) - req_attn):
                errors.append(ValidationIssue("ERROR", "unexpected_field", f"{rp}.{key}", "extra"))
            if req_attn - set(row.keys()):
                continue

            m_val = row["M_draft_tokens"]
            if not _is_real_int(m_val) or not _is_finite_number(m_val) or int(m_val) <= 0:
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "invalid_positive_int",
                        f"{rp}.M_draft_tokens",
                        "must be a finite positive integer",
                    )
                )
                continue
            m_int = int(m_val)
            if seen_m and m_int <= seen_m[-1]:
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "unsorted_batch_dimension",
                        f"{rp}.M_draft_tokens",
                        "M_draft_tokens must be unique and strictly ascending",
                    )
                )
            seen_m.append(m_int)

            if not _is_non_empty_str(row["attn_kernel"]):
                errors.append(
                    ValidationIssue("ERROR", "invalid_field", f"{rp}.attn_kernel", "non-empty str")
                )

            pos_nums = (
                "sdpa_fp16_ms",
                "ours_int8kv_ms",
                "raw_speedup_x",
                "clock_adj_speedup_x",
                "sdpa_sm_mhz",
                "ours_sm_mhz",
                "eff_kv_bw_gb_s",
            )
            nums_ok = True
            for nkey in pos_nums:
                if not _is_finite_number(row[nkey]) or float(row[nkey]) <= 0.0:
                    errors.append(
                        ValidationIssue(
                            "ERROR",
                            "invalid_positive_number",
                            f"{rp}.{nkey}",
                            "must be a finite positive number",
                        )
                    )
                    nums_ok = False
            if not nums_ok:
                continue

            s_ms = float(row["sdpa_fp16_ms"])
            o_ms = float(row["ours_int8kv_ms"])
            raw_x = float(row["raw_speedup_x"])
            clk_x = float(row["clock_adj_speedup_x"])
            s_clk = float(row["sdpa_sm_mhz"])
            o_clk = float(row["ours_sm_mhz"])

            exp_raw = s_ms / o_ms
            if not (exp_raw > 0.0 and math.isfinite(exp_raw)):
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "invalid_numeric",
                        f"{rp}.raw_speedup_x",
                        "computed sdpa/ours ratio must be finite and positive (underflow/overflow)",
                    )
                )
            else:
                if not _approx_equal(raw_x, exp_raw, rel_tol=0.005, abs_tol=0.005):
                    errors.append(
                        ValidationIssue(
                            "ERROR",
                            "raw_speedup_math_mismatch",
                            f"{rp}.raw_speedup_x",
                            f"recorded {raw_x:.4f}x disagrees with sdpa/ours {exp_raw:.4f}x",
                        )
                    )

                clk_ratio = s_clk / o_clk
                exp_clk = exp_raw * clk_ratio
                if not (
                    clk_ratio > 0.0
                    and math.isfinite(clk_ratio)
                    and exp_clk > 0.0
                    and math.isfinite(exp_clk)
                ):
                    errors.append(
                        ValidationIssue(
                            "ERROR",
                            "invalid_numeric",
                            f"{rp}.clock_adj_speedup_x",
                            "computed clock-adjusted speedup must be finite and positive "
                            "(underflow/overflow)",
                        )
                    )
                elif not _approx_equal(clk_x, exp_clk, rel_tol=0.005, abs_tol=0.005):
                    errors.append(
                        ValidationIssue(
                            "ERROR",
                            "clock_adj_math_mismatch",
                            f"{rp}.clock_adj_speedup_x",
                            f"recorded {clk_x:.4f}x disagrees with clock-adjusted {exp_clk:.4f}x",
                        )
                    )

            clk_conservative = (o_clk - s_clk) <= CLOCK_CONSERVATIVE_TOLERANCE_MHZ
            inflation_pct = _compute_clock_delta_pct(s_clk, o_clk)
            if inflation_pct is None:
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "non_finite_metric",
                        f"{rp}.clock_delta_pct",
                        "computed clock_delta_pct must be finite (overflow/underflow)",
                    )
                )
            if not clk_conservative:
                any_non_conservative_clock = True
                boost_detail = (
                    f"+{inflation_pct:.2f}% boost"
                    if inflation_pct is not None
                    else "non-finite boost delta"
                )
                caveats.append(
                    ValidationIssue(
                        "CAVEAT",
                        "non_conservative_clock",
                        f"{rp}",
                        f"M={m_int} candidate clock {o_clk:.1f} MHz exceeded baseline "
                        f"{s_clk:.1f} MHz ({boost_detail}); "
                        f"cite clock_adj_speedup_x={clk_x:.4f}x over raw {raw_x:.4f}x",
                    )
                )
            if raw_x >= 1.0 and clk_x < 1.0:
                any_clock_reversal = True
                caveats.append(
                    ValidationIssue(
                        "CAVEAT",
                        "clock_inflation_reversal",
                        f"{rp}",
                        f"M={m_int} raw {raw_x:.4f}x reverses to {clk_x:.4f}x "
                        "after clock adjustment",
                    )
                )
            if clk_x < 1.0:
                any_regression = True
                caveats.append(
                    ValidationIssue(
                        "CAVEAT",
                        "clock_adjusted_regression",
                        f"{rp}",
                        f"M={m_int} attention-only clock-adjusted regression ({clk_x:.4f}x < 1.0x)",
                    )
                )

            attn_summary_rows.append(
                {
                    "M": m_int,
                    "kernel": str(row["attn_kernel"]),
                    "raw_speedup_x": raw_x,
                    "clock_adj_speedup_x": clk_x,
                    "sdpa_sm_mhz": s_clk,
                    "ours_sm_mhz": o_clk,
                    "clock_delta_pct": inflation_pct,
                    "clock_conservative": clk_conservative,
                    "eff_kv_bw_gb_s": float(row["eff_kv_bw_gb_s"]),
                }
            )

    # Full-layer results table validation
    full_rows = receipt.get("full_layer_results")
    full_summary_rows: list[dict[str, Any]] = []
    if not isinstance(full_rows, list) or not full_rows:
        errors.append(
            ValidationIssue(
                "ERROR",
                "invalid_table",
                "full_layer_results",
                "must be a non-empty array of full-layer result rows",
            )
        )
    else:
        seen_full_m: list[int] = []
        req_full = {
            "M_draft_tokens",
            "active_linear_kernel",
            "active_attn_kernel",
            "seq_len",
            "eager_layer_ms",
            "unified_layer_ms",
            "raw_speedup_x",
            "clock_adj_speedup_x",
            "eager_32L_tok_s",
            "unified_32L_tok_s",
            "eager_avg_w",
            "unified_avg_w",
            "eager_mj_per_tok_32L",
            "unified_mj_per_tok_32L",
            "energy_delta_pct",
            "eager_sm_mhz_avg",
            "unified_sm_mhz_avg",
            "clock_conservative",
        }
        for idx, row in enumerate(full_rows):
            rp = f"full_layer_results[{idx}]"
            if not isinstance(row, dict):
                errors.append(ValidationIssue("ERROR", "invalid_type", rp, "row must be an object"))
                continue
            for key in sorted(req_full - set(row.keys())):
                errors.append(ValidationIssue("ERROR", "missing_field", f"{rp}.{key}", "missing"))
            for key in sorted(set(row.keys()) - req_full):
                errors.append(ValidationIssue("ERROR", "unexpected_field", f"{rp}.{key}", "extra"))
            if req_full - set(row.keys()):
                continue

            m_val = row["M_draft_tokens"]
            if not _is_real_int(m_val) or not _is_finite_number(m_val) or int(m_val) <= 0:
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "invalid_positive_int",
                        f"{rp}.M_draft_tokens",
                        "must be a finite positive integer",
                    )
                )
                continue
            m_int = int(m_val)
            if seen_full_m and m_int <= seen_full_m[-1]:
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "unsorted_batch_dimension",
                        f"{rp}.M_draft_tokens",
                        "M_draft_tokens must be unique and strictly ascending",
                    )
                )
            seen_full_m.append(m_int)

            for skey in ("active_linear_kernel", "active_attn_kernel"):
                if not _is_non_empty_str(row[skey]):
                    errors.append(
                        ValidationIssue("ERROR", "invalid_field", f"{rp}.{skey}", "non-empty str")
                    )

            row_seq = row["seq_len"]
            if not _is_real_int(row_seq) or int(row_seq) <= 0:
                errors.append(
                    ValidationIssue("ERROR", "invalid_positive_int", f"{rp}.seq_len", "> 0")
                )
            elif declared_seq_len is not None and int(row_seq) != declared_seq_len:
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "seq_len_mismatch",
                        f"{rp}.seq_len",
                        f"row seq_len {row_seq} != model_config.seq_len {declared_seq_len}",
                    )
                )

            if not isinstance(row["clock_conservative"], bool):
                errors.append(
                    ValidationIssue("ERROR", "invalid_type", f"{rp}.clock_conservative", "boolean")
                )
                continue

            full_pos_nums = (
                "eager_layer_ms",
                "unified_layer_ms",
                "raw_speedup_x",
                "clock_adj_speedup_x",
                "eager_32L_tok_s",
                "unified_32L_tok_s",
                "eager_avg_w",
                "unified_avg_w",
                "eager_mj_per_tok_32L",
                "unified_mj_per_tok_32L",
                "eager_sm_mhz_avg",
                "unified_sm_mhz_avg",
            )
            nums_ok = True
            for nkey in full_pos_nums:
                if not _is_finite_number(row[nkey]) or float(row[nkey]) <= 0.0:
                    errors.append(
                        ValidationIssue(
                            "ERROR",
                            "invalid_positive_number",
                            f"{rp}.{nkey}",
                            "must be a finite positive number",
                        )
                    )
                    nums_ok = False
            if not _is_finite_number(row["energy_delta_pct"]):
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "invalid_numeric",
                        f"{rp}.energy_delta_pct",
                        "must be a finite number",
                    )
                )
                nums_ok = False
            if not nums_ok:
                continue

            e_ms = float(row["eager_layer_ms"])
            u_ms = float(row["unified_layer_ms"])
            raw_x = float(row["raw_speedup_x"])
            clk_x = float(row["clock_adj_speedup_x"])
            e_tok = float(row["eager_32L_tok_s"])
            u_tok = float(row["unified_32L_tok_s"])
            e_w = float(row["eager_avg_w"])
            u_w = float(row["unified_avg_w"])
            e_mj = float(row["eager_mj_per_tok_32L"])
            u_mj = float(row["unified_mj_per_tok_32L"])
            e_delta = float(row["energy_delta_pct"])
            e_clk = float(row["eager_sm_mhz_avg"])
            u_clk = float(row["unified_sm_mhz_avg"])
            recorded_conservative = bool(row["clock_conservative"])

            exp_raw = e_ms / u_ms
            if not (exp_raw > 0.0 and math.isfinite(exp_raw)):
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "invalid_numeric",
                        f"{rp}.raw_speedup_x",
                        "computed eager/unified ratio must be finite and positive "
                        "(underflow/overflow)",
                    )
                )
            else:
                if not _approx_equal(raw_x, exp_raw, rel_tol=0.005, abs_tol=0.005):
                    errors.append(
                        ValidationIssue(
                            "ERROR",
                            "raw_speedup_math_mismatch",
                            f"{rp}.raw_speedup_x",
                            f"recorded {raw_x:.4f}x disagrees with eager/unified {exp_raw:.4f}x",
                        )
                    )

                clk_ratio = e_clk / u_clk
                exp_clk = exp_raw * clk_ratio
                if not (
                    clk_ratio > 0.0
                    and math.isfinite(clk_ratio)
                    and exp_clk > 0.0
                    and math.isfinite(exp_clk)
                ):
                    errors.append(
                        ValidationIssue(
                            "ERROR",
                            "invalid_numeric",
                            f"{rp}.clock_adj_speedup_x",
                            "computed clock-adjusted speedup must be finite and positive "
                            "(underflow/overflow)",
                        )
                    )
                elif not _approx_equal(clk_x, exp_clk, rel_tol=0.005, abs_tol=0.005):
                    errors.append(
                        ValidationIssue(
                            "ERROR",
                            "clock_adj_math_mismatch",
                            f"{rp}.clock_adj_speedup_x",
                            f"recorded {clk_x:.4f}x disagrees with clock-adjusted {exp_clk:.4f}x",
                        )
                    )

            e_total_s = 32.0 * e_ms / 1000.0
            u_total_s = 32.0 * u_ms / 1000.0
            if not (e_total_s > 0.0 and math.isfinite(e_total_s)):
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "invalid_numeric",
                        f"{rp}.eager_layer_ms",
                        "computed 32L eager duration must be finite and positive "
                        "(underflow/overflow)",
                    )
                )
            else:
                exp_e_tok = m_int / e_total_s
                if not (exp_e_tok > 0.0 and math.isfinite(exp_e_tok)):
                    errors.append(
                        ValidationIssue(
                            "ERROR",
                            "invalid_numeric",
                            f"{rp}.eager_32L_tok_s",
                            "computed eager_32L_tok_s must be finite and positive "
                            "(underflow/overflow)",
                        )
                    )
                elif not _approx_equal(e_tok, exp_e_tok, rel_tol=0.005, abs_tol=0.05):
                    errors.append(
                        ValidationIssue(
                            "ERROR",
                            "throughput_math_mismatch",
                            f"{rp}.eager_32L_tok_s",
                            f"recorded {e_tok:.2f} disagrees with {exp_e_tok:.2f} tok/s",
                        )
                    )

            if not (u_total_s > 0.0 and math.isfinite(u_total_s)):
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "invalid_numeric",
                        f"{rp}.unified_layer_ms",
                        "computed 32L unified duration must be finite and positive "
                        "(underflow/overflow)",
                    )
                )
            else:
                exp_u_tok = m_int / u_total_s
                if not (exp_u_tok > 0.0 and math.isfinite(exp_u_tok)):
                    errors.append(
                        ValidationIssue(
                            "ERROR",
                            "invalid_numeric",
                            f"{rp}.unified_32L_tok_s",
                            "computed unified_32L_tok_s must be finite and positive "
                            "(underflow/overflow)",
                        )
                    )
                elif not _approx_equal(u_tok, exp_u_tok, rel_tol=0.005, abs_tol=0.05):
                    errors.append(
                        ValidationIssue(
                            "ERROR",
                            "throughput_math_mismatch",
                            f"{rp}.unified_32L_tok_s",
                            f"recorded {u_tok:.2f} disagrees with {exp_u_tok:.2f} tok/s",
                        )
                    )

            exp_e_mj = (e_w * 32.0 * e_ms) / m_int
            exp_u_mj = (u_w * 32.0 * u_ms) / m_int
            e_mj_ok = exp_e_mj > 0.0 and math.isfinite(exp_e_mj)
            u_mj_ok = exp_u_mj > 0.0 and math.isfinite(exp_u_mj)
            if not e_mj_ok:
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "invalid_numeric",
                        f"{rp}.eager_mj_per_tok_32L",
                        "computed eager_mj_per_tok_32L must be finite and positive "
                        "(underflow/overflow)",
                    )
                )
            elif not _approx_equal(e_mj, exp_e_mj, rel_tol=0.005, abs_tol=0.1):
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "energy_math_mismatch",
                        f"{rp}.eager_mj_per_tok_32L",
                        f"recorded {e_mj:.2f} disagrees with {exp_e_mj:.2f} mJ/tok",
                    )
                )
            if not u_mj_ok:
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "invalid_numeric",
                        f"{rp}.unified_mj_per_tok_32L",
                        "computed unified_mj_per_tok_32L must be finite and positive "
                        "(underflow/overflow)",
                    )
                )
            elif not _approx_equal(u_mj, exp_u_mj, rel_tol=0.005, abs_tol=0.1):
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "energy_math_mismatch",
                        f"{rp}.unified_mj_per_tok_32L",
                        f"recorded {u_mj:.2f} disagrees with {exp_u_mj:.2f} mJ/tok",
                    )
                )

            if e_mj_ok and u_mj_ok:
                exp_delta = ((exp_u_mj - exp_e_mj) / exp_e_mj) * 100.0
                if not math.isfinite(exp_delta):
                    errors.append(
                        ValidationIssue(
                            "ERROR",
                            "invalid_numeric",
                            f"{rp}.energy_delta_pct",
                            "computed energy_delta_pct must be finite (underflow/overflow)",
                        )
                    )
                elif not _approx_equal(e_delta, exp_delta, rel_tol=0.01, abs_tol=0.15):
                    errors.append(
                        ValidationIssue(
                            "ERROR",
                            "energy_delta_math_mismatch",
                            f"{rp}.energy_delta_pct",
                            f"recorded {e_delta:.2f}% disagrees with {exp_delta:.2f}%",
                        )
                    )

            expected_conservative = (u_clk - e_clk) <= CLOCK_CONSERVATIVE_TOLERANCE_MHZ
            if recorded_conservative != expected_conservative:
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "clock_conservative_mismatch",
                        f"{rp}.clock_conservative",
                        f"clock_conservative={recorded_conservative} contradicts "
                        f"unified={u_clk:.1f} MHz vs eager={e_clk:.1f} MHz",
                    )
                )

            inflation_pct = _compute_clock_delta_pct(e_clk, u_clk)
            if inflation_pct is None:
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "non_finite_metric",
                        f"{rp}.clock_delta_pct",
                        "computed clock_delta_pct must be finite (overflow/underflow)",
                    )
                )
            if not expected_conservative:
                any_non_conservative_clock = True
                boost_detail = (
                    f"+{inflation_pct:.2f}% boost"
                    if inflation_pct is not None
                    else "non-finite boost delta"
                )
                caveats.append(
                    ValidationIssue(
                        "CAVEAT",
                        "non_conservative_clock",
                        f"{rp}",
                        f"M={m_int} full-layer unified clock {u_clk:.1f} MHz exceeded eager "
                        f"{e_clk:.1f} MHz ({boost_detail}); "
                        f"report clock_adj_speedup_x={clk_x:.4f}x",
                    )
                )
            if raw_x >= 1.0 and clk_x < 1.0:
                any_clock_reversal = True
                caveats.append(
                    ValidationIssue(
                        "CAVEAT",
                        "clock_inflation_reversal",
                        f"{rp}",
                        f"M={m_int} full-layer raw {raw_x:.4f}x reverses to {clk_x:.4f}x "
                        "after clock adjustment",
                    )
                )
            if clk_x < 1.0:
                any_regression = True
                caveats.append(
                    ValidationIssue(
                        "CAVEAT",
                        "clock_adjusted_regression",
                        f"{rp}",
                        f"M={m_int} full-layer clock-adjusted regression ({clk_x:.4f}x < 1.0x)",
                    )
                )

            full_summary_rows.append(
                {
                    "M": m_int,
                    "linear_kernel": str(row["active_linear_kernel"]),
                    "attn_kernel": str(row["active_attn_kernel"]),
                    "raw_speedup_x": raw_x,
                    "clock_adj_speedup_x": clk_x,
                    "eager_sm_mhz": e_clk,
                    "unified_sm_mhz": u_clk,
                    "clock_delta_pct": inflation_pct,
                    "clock_conservative": expected_conservative,
                    "energy_delta_pct": e_delta,
                    "unified_32L_tok_s": u_tok,
                }
            )

    # Explicit caveat enforcement
    raw_caveats = receipt.get("caveats")
    caveat_texts: list[str] = []
    if require_caveats:
        if (
            not isinstance(raw_caveats, list)
            or not raw_caveats
            or not all(_is_non_empty_str(c) for c in raw_caveats)
        ):
            errors.append(
                ValidationIssue(
                    "ERROR",
                    "missing_explicit_caveats",
                    "caveats",
                    "E35 receipts must include a non-empty list of explicit disclosure caveats",
                )
            )
        else:
            caveat_texts = [str(c).strip() for c in raw_caveats]
            corpus = " ".join(caveat_texts).lower()

            if not any(tok in corpus for tok in ("clock", "mhz", "boost")):
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "missing_clock_caveat",
                        "caveats",
                        "caveats must explicitly disclose raw vs clock-adjusted "
                        "SM frequency handling",
                    )
                )
            if not any(
                tok in corpus
                for tok in (
                    "nvml",
                    "board power",
                    "non-wall",
                    "wall overhead",
                    "wall power",
                    "silicon power",
                )
            ):
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "missing_power_provenance_caveat",
                        "caveats",
                        "caveats must explicitly disclose NVML silicon board power "
                        "excludes wall overhead",
                    )
                )
            if not any(
                tok in corpus for tok in ("32l", "single-layer", "single layer", "extrapolat")
            ):
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "missing_layer_projection_caveat",
                        "caveats",
                        "caveats must disclose single-layer to 32-layer (32L) "
                        "throughput/energy projection",
                    )
                )
            if (synthetic or sim_only is True) and not any(
                tok in corpus for tok in ("synthetic", "simulated", "fixture")
            ):
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "missing_synthetic_disclosure_caveat",
                        "caveats",
                        "synthetic or simulation_only receipts must explicitly "
                        "disclose non-measured status",
                    )
                )
            if any_regression and not any(
                tok in corpus
                for tok in ("regression", "slowdown", "< 1.0", "below 1.0", "sub-1", "slower")
            ):
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "missing_regression_disclosure_caveat",
                        "caveats",
                        "receipts containing <1.0x rows must explicitly disclose "
                        "regressions in caveats",
                    )
                )
    elif isinstance(raw_caveats, list) and all(_is_non_empty_str(c) for c in raw_caveats):
        caveat_texts = [str(c).strip() for c in raw_caveats]

    if synthetic or sim_only is True:
        caveats.append(
            ValidationIssue(
                "CAVEAT",
                "synthetic_or_simulated_receipt",
                "synthetic",
                "Receipt is synthetic/simulated and must never be cited as "
                "live silicon measurement",
            )
        )

    # Canonical digest verification
    try:
        digest_ok, expected_digest, recorded_digest = verify_receipt_digest(
            receipt, digest_field="receipt_sha256", allow_compact_compat=True
        )
    except (StrictJsonError, OverflowError, RecursionError) as exc:
        digest_ok, expected_digest, recorded_digest = False, "", ""
        errors.append(ValidationIssue("ERROR", "strict_json_error", "receipt_sha256", str(exc)))
    else:
        if not digest_ok:
            errors.append(
                ValidationIssue(
                    "ERROR",
                    "digest_mismatch",
                    "receipt_sha256",
                    f"receipt_sha256 mismatch: expected {expected_digest}, got {recorded_digest!r}",
                )
            )

    opsec_findings = _scan_receipt_opsec(receipt, source_name)
    for finding in opsec_findings:
        errors.append(
            ValidationIssue(
                "ERROR",
                f"opsec_{finding.code}",
                "opsec",
                f"OPSEC leak detected ({finding.code}): {finding.detail}",
            )
        )

    summary: dict[str, Any] = {
        "kind": "turing_sm75_e35",
        "experiment_id": str(experiment_id or ""),
        "gpu_name": gpu_name,
        "compute_capability": compute_cap,
        "simulation_only": bool(sim_only) if isinstance(sim_only, bool) else False,
        "synthetic": synthetic,
        "min_positive_control_cos": min_cosine,
        "max_positive_control_abs_err": max_abs_err,
        "any_non_conservative_clock": any_non_conservative_clock,
        "any_clock_inflation_reversal": any_clock_reversal,
        "any_clock_adjusted_regression": any_regression,
        "explicit_caveats": caveat_texts,
        "attn_rows": attn_summary_rows,
        "full_layer_rows": full_summary_rows,
    }
    _enforce_finite_summary(summary, errors)

    return ValidationResult(
        ok=len(errors) == 0,
        schema=E35_SCHEMA_VERSION,
        receipt_id=str(experiment_id or "<unknown>"),
        digest_field="receipt_sha256",
        digest_sha256=recorded_digest if digest_ok else expected_digest,
        synthetic=synthetic,
        errors=tuple(errors),
        caveats=tuple(caveats),
        opsec_findings=opsec_findings,
        summary=summary,
    )


def validate_outrigger_receipt(
    receipt: dict[str, Any],
    *,
    source_name: str = "<memory>",
) -> ValidationResult:
    """Validate an Outrigger fork-and-validate round-trip receipt."""
    errors: list[ValidationIssue] = []
    caveats: list[ValidationIssue] = []

    missing = sorted(_OUTRIGGER_REQUIRED_KEYS - set(receipt.keys()))
    for key in missing:
        errors.append(
            ValidationIssue("ERROR", "missing_field", key, f"required key {key!r} absent")
        )

    extra = sorted(set(receipt.keys()) - _OUTRIGGER_ALLOWED_KEYS)
    for key in extra:
        errors.append(
            ValidationIssue("ERROR", "unexpected_field", key, f"unexpected key {key!r} disallowed")
        )

    if receipt.get("schema") != OUTRIGGER_SCHEMA:
        errors.append(
            ValidationIssue("ERROR", "schema_mismatch", "schema", f"expected {OUTRIGGER_SCHEMA!r}")
        )

    if not _is_iso_utc(receipt.get("created_at")):
        errors.append(
            ValidationIssue(
                "ERROR",
                "invalid_timestamp",
                "created_at",
                "must be ISO-8601 UTC YYYY-MM-DDTHH:MM:SSZ",
            )
        )

    task_id = receipt.get("task_id")
    if not _is_non_empty_str(task_id):
        errors.append(ValidationIssue("ERROR", "invalid_field", "task_id", "non-empty string"))

    repo = receipt.get("repo")
    if not isinstance(repo, str) or not _REPO_SLUG_RE.fullmatch(repo):
        errors.append(
            ValidationIssue("ERROR", "invalid_repo_slug", "repo", "must match 'owner/name'")
        )

    if not _is_non_empty_str(receipt.get("source")):
        errors.append(ValidationIssue("ERROR", "invalid_field", "source", "non-empty string"))

    pinned_base_sha = receipt.get("pinned_base_sha")
    candidate_sha = receipt.get("candidate_sha")
    if not is_lower_hex(pinned_base_sha, 40):
        errors.append(
            ValidationIssue(
                "ERROR", "invalid_git_sha", "pinned_base_sha", "must be 40-char lowercase hex SHA"
            )
        )
    if not is_lower_hex(candidate_sha, 40):
        errors.append(
            ValidationIssue(
                "ERROR", "invalid_git_sha", "candidate_sha", "must be 40-char lowercase hex SHA"
            )
        )

    lease_epoch = receipt.get("lease_epoch")
    if not _is_real_int(lease_epoch) or int(lease_epoch) < 0:
        errors.append(
            ValidationIssue("ERROR", "invalid_int", "lease_epoch", "must be non-negative integer")
        )

    if not is_lower_hex(receipt.get("acceptance_tests_sha256"), SHA256_HEX_LEN):
        errors.append(
            ValidationIssue(
                "ERROR",
                "invalid_sha256",
                "acceptance_tests_sha256",
                "must be 64-char lowercase hex SHA-256",
            )
        )

    if "external_references" in receipt:
        ext_refs = receipt["external_references"]
        if not _is_real_int(ext_refs) or int(ext_refs) != 0:
            errors.append(
                ValidationIssue(
                    "ERROR",
                    "external_references_nonzero",
                    "external_references",
                    f"external_references must equal 0, got {ext_refs!r}",
                )
            )

    synthetic_raw = receipt.get("synthetic", False)
    if not isinstance(synthetic_raw, bool):
        errors.append(ValidationIssue("ERROR", "invalid_type", "synthetic", "must be a boolean"))
        synthetic = False
    else:
        synthetic = synthetic_raw

    verdict = receipt.get("verdict")
    valid_verdicts = {"PASS", "FAIL", "BLOCKED", "COULD_NOT_LOOK"}
    if not isinstance(verdict, str) or verdict not in valid_verdicts:
        errors.append(
            ValidationIssue(
                "ERROR",
                "invalid_verdict",
                "verdict",
                f"verdict must be one of {sorted(valid_verdicts)}",
            )
        )

    if not _is_non_empty_str(receipt.get("reason")):
        errors.append(ValidationIssue("ERROR", "invalid_field", "reason", "non-empty string"))

    # Inspection validation
    inspection = receipt.get("inspection")
    insp_clean: bool | None = None
    changed_paths: list[str] = []
    tree_sha = ""
    diff_sha = ""
    violations_count = 0

    if inspection is None:
        if verdict != "COULD_NOT_LOOK":
            errors.append(
                ValidationIssue(
                    "ERROR",
                    "missing_inspection",
                    "inspection",
                    "inspection may only be null when verdict == 'COULD_NOT_LOOK'",
                )
            )
    elif not isinstance(inspection, dict):
        errors.append(ValidationIssue("ERROR", "invalid_type", "inspection", "must be object/null"))
    else:
        req_insp = {
            "base_sha",
            "candidate_sha",
            "tree_sha256",
            "diff_sha256",
            "tree_content_sha256",
            "changed_paths",
            "violations",
            "clean",
        }
        for key in sorted(req_insp - set(inspection.keys())):
            errors.append(
                ValidationIssue("ERROR", "missing_field", f"inspection.{key}", "missing key")
            )
        for key in sorted(set(inspection.keys()) - req_insp):
            errors.append(
                ValidationIssue("ERROR", "unexpected_field", f"inspection.{key}", "extra key")
            )

        if inspection.get("base_sha") != pinned_base_sha:
            errors.append(
                ValidationIssue(
                    "ERROR",
                    "base_sha_mismatch",
                    "inspection.base_sha",
                    "inspection.base_sha must equal pinned_base_sha",
                )
            )
        if inspection.get("candidate_sha") != candidate_sha:
            errors.append(
                ValidationIssue(
                    "ERROR",
                    "candidate_sha_mismatch",
                    "inspection.candidate_sha",
                    "inspection.candidate_sha must equal candidate_sha",
                )
            )

        raw_tree = inspection.get("tree_sha256")
        if not (is_lower_hex(raw_tree, 40) or is_lower_hex(raw_tree, 64)):
            errors.append(
                ValidationIssue(
                    "ERROR",
                    "invalid_tree_sha",
                    "inspection.tree_sha256",
                    "must be 40-char git tree OID or 64-char SHA-256 hex",
                )
            )
        else:
            tree_sha = str(raw_tree)

        raw_diff = inspection.get("diff_sha256")
        if not is_lower_hex(raw_diff, SHA256_HEX_LEN):
            errors.append(
                ValidationIssue(
                    "ERROR",
                    "invalid_sha256",
                    "inspection.diff_sha256",
                    "must be 64-char lowercase hex SHA-256",
                )
            )
        else:
            diff_sha = str(raw_diff)

        if not is_lower_hex(inspection.get("tree_content_sha256"), SHA256_HEX_LEN):
            errors.append(
                ValidationIssue(
                    "ERROR",
                    "invalid_sha256",
                    "inspection.tree_content_sha256",
                    "must be 64-char lowercase hex SHA-256",
                )
            )

        raw_clean = inspection.get("clean")
        if not isinstance(raw_clean, bool):
            errors.append(
                ValidationIssue("ERROR", "invalid_type", "inspection.clean", "must be boolean")
            )
        else:
            insp_clean = raw_clean

        raw_violations = inspection.get("violations")
        if not isinstance(raw_violations, list):
            errors.append(
                ValidationIssue("ERROR", "invalid_type", "inspection.violations", "must be array")
            )
        else:
            violations_count = len(raw_violations)
            for idx, v_item in enumerate(raw_violations):
                if not isinstance(v_item, dict) or not _is_non_empty_str(v_item.get("code")):
                    errors.append(
                        ValidationIssue(
                            "ERROR",
                            "invalid_violation",
                            f"inspection.violations[{idx}]",
                            "violation entry must be an object with non-empty 'code'",
                        )
                    )
            if insp_clean is not None and insp_clean != (violations_count == 0):
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "clean_flag_contradiction",
                        "inspection.clean",
                        f"clean={insp_clean} contradicts violations count={violations_count}",
                    )
                )

        raw_paths = inspection.get("changed_paths")
        if not isinstance(raw_paths, list):
            errors.append(
                ValidationIssue(
                    "ERROR", "invalid_type", "inspection.changed_paths", "must be array"
                )
            )
        else:
            for idx, p_item in enumerate(raw_paths):
                path_err = _check_safe_relative_path(p_item)
                if path_err is not None:
                    errors.append(
                        ValidationIssue(
                            "ERROR",
                            "unsafe_changed_path",
                            f"inspection.changed_paths[{idx}]",
                            path_err,
                        )
                    )
                    continue
                p_str = str(p_item)
                changed_paths.append(p_str)
                if insp_clean is True and any(
                    p_str == pref or p_str.startswith(pref + "/") for pref in _FORBIDDEN_CI_PREFIXES
                ):
                    errors.append(
                        ValidationIssue(
                            "ERROR",
                            "forbidden_ci_path_marked_clean",
                            f"inspection.changed_paths[{idx}]",
                            f"forbidden CI path {p_str!r} cannot appear in a clean inspection",
                        )
                    )

    # acceptance_paths_changed subset check
    acc_changed = receipt.get("acceptance_paths_changed")
    if not isinstance(acc_changed, list) or not all(isinstance(x, str) for x in acc_changed):
        errors.append(
            ValidationIssue(
                "ERROR", "invalid_type", "acceptance_paths_changed", "must be array of strings"
            )
        )
    elif inspection is not None:
        changed_set = set(changed_paths)
        for p_item in acc_changed:
            if p_item not in changed_set:
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "acceptance_path_not_in_diff",
                        "acceptance_paths_changed",
                        f"path {p_item!r} not present in inspection.changed_paths",
                    )
                )

    # Sandbox & network isolation
    sandbox = receipt.get("sandbox")
    sandbox_mode = ""
    sandbox_network = ""
    if not isinstance(sandbox, dict):
        errors.append(ValidationIssue("ERROR", "invalid_type", "sandbox", "must be JSON object"))
    else:
        sandbox_mode = str(sandbox.get("mode", ""))
        sandbox_network = str(sandbox.get("network", ""))
        if sandbox_mode not in {"bwrap", "container", "none"}:
            errors.append(
                ValidationIssue("ERROR", "invalid_sandbox_mode", "sandbox.mode", "unsupported mode")
            )
        if sandbox_network not in {"unshare-net", "disabled", "not-run", "host"}:
            errors.append(
                ValidationIssue(
                    "ERROR", "invalid_sandbox_network", "sandbox.network", "unsupported network"
                )
            )
        if verdict == "PASS":
            if sandbox_mode == "none":
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "unsandboxed_pass_forbidden",
                        "sandbox.mode",
                        "PASS verdict requires isolated sandbox mode ('bwrap' or 'container')",
                    )
                )
            if sandbox_network not in {"unshare-net", "disabled"}:
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "network_isolated_pass_required",
                        "sandbox.network",
                        "PASS verdict requires isolated network ('unshare-net' or 'disabled')",
                    )
                )

    # Stripped environment keys check
    env_keys = receipt.get("env_keys")
    if not isinstance(env_keys, list) or not all(_is_non_empty_str(k) for k in env_keys):
        errors.append(
            ValidationIssue(
                "ERROR", "invalid_type", "env_keys", "must be array of non-empty strings"
            )
        )
    else:
        for idx, env_name in enumerate(env_keys):
            if _SECRET_ENV_KEY_RE.search(str(env_name)):
                errors.append(
                    ValidationIssue(
                        "ERROR",
                        "secret_env_key_exposed",
                        f"env_keys[{idx}]",
                        f"credential-shaped environment variable {env_name!r} forbidden in sandbox",
                    )
                )

    # Tests array consistency
    tests = receipt.get("tests")
    all_tests_passed = True
    tests_count = 0
    if not isinstance(tests, list):
        errors.append(ValidationIssue("ERROR", "invalid_type", "tests", "must be a JSON array"))
    else:
        tests_count = len(tests)
        for idx, t_item in enumerate(tests):
            tp = f"tests[{idx}]"
            if not isinstance(t_item, dict):
                errors.append(ValidationIssue("ERROR", "invalid_type", tp, "must be JSON object"))
                all_tests_passed = False
                continue
            argv = t_item.get("argv")
            exit_code = t_item.get("exit_code")
            t_elapsed = t_item.get("elapsed_s")
            if (
                not isinstance(argv, list)
                or not argv
                or not all(_is_non_empty_str(a) for a in argv)
            ):
                errors.append(
                    ValidationIssue("ERROR", "invalid_argv", f"{tp}.argv", "non-empty string list")
                )
            exit_code_int: int | None = None
            if not _is_real_int(exit_code):
                errors.append(
                    ValidationIssue("ERROR", "invalid_exit_code", f"{tp}.exit_code", "integer")
                )
                all_tests_passed = False
            else:
                exit_code_int = int(exit_code)
                if exit_code_int != 0:
                    all_tests_passed = False
            if not _is_finite_number(t_elapsed) or float(t_elapsed) < 0.0:
                errors.append(
                    ValidationIssue(
                        "ERROR", "invalid_numeric", f"{tp}.elapsed_s", "finite non-negative number"
                    )
                )

            present_counts: dict[str, int] = {}
            counts_valid = True
            for count_key in ("passed", "failed", "skipped"):
                if count_key in t_item:
                    raw_count = t_item[count_key]
                    if not _is_real_int(raw_count) or int(raw_count) < 0:
                        errors.append(
                            ValidationIssue(
                                "ERROR",
                                "invalid_test_count",
                                f"{tp}.{count_key}",
                                "must be a non-negative integer",
                            )
                        )
                        counts_valid = False
                        all_tests_passed = False
                    else:
                        present_counts[count_key] = int(raw_count)

            if counts_valid and present_counts:
                failed_n = present_counts.get("failed", 0)
                total_counted = (
                    present_counts.get("passed", 0) + failed_n + present_counts.get("skipped", 0)
                )
                if failed_n > 0:
                    all_tests_passed = False
                    if exit_code_int == 0:
                        errors.append(
                            ValidationIssue(
                                "ERROR",
                                "test_count_contradiction",
                                f"{tp}.failed",
                                f"failed={failed_n} contradicts exit_code == 0",
                            )
                        )
                if exit_code_int == 0 and total_counted <= 0:
                    all_tests_passed = False
                    errors.append(
                        ValidationIssue(
                            "ERROR",
                            "empty_test_counts",
                            tp,
                            "recorded test counts (passed + failed + skipped) must be > 0 "
                            "when exit_code == 0",
                        )
                    )

    # Verdict cross-checks
    if verdict == "PASS":
        if insp_clean is not True:
            errors.append(
                ValidationIssue(
                    "ERROR",
                    "verdict_contradiction",
                    "verdict",
                    "PASS requires inspection.clean=true",
                )
            )
        if tests_count == 0 or not all_tests_passed:
            errors.append(
                ValidationIssue(
                    "ERROR",
                    "verdict_contradiction",
                    "verdict",
                    "PASS requires >= 1 executed acceptance test with exit_code == 0 "
                    "and consistent non-failing test counts (failed == 0)",
                )
            )
    elif verdict == "BLOCKED" and insp_clean is not False:
        errors.append(
            ValidationIssue(
                "ERROR",
                "verdict_contradiction",
                "verdict",
                "BLOCKED requires inspection.clean=false with recorded violations",
            )
        )

    # Timing and CPU savings accounting
    elapsed_s = receipt.get("elapsed_s")
    val_cpu_s = receipt.get("validator_cpu_s")
    base_cpu_s = receipt.get("baseline_local_cpu_s")
    savings_basis = receipt.get("savings_basis")
    saved_cpu_s = receipt.get("estimated_local_cpu_s_saved")

    if not _is_finite_number(elapsed_s) or float(elapsed_s) < 0.0:
        errors.append(
            ValidationIssue("ERROR", "invalid_numeric", "elapsed_s", "finite non-negative number")
        )
    if not _is_finite_number(val_cpu_s) or float(val_cpu_s) < 0.0:
        errors.append(
            ValidationIssue(
                "ERROR", "invalid_numeric", "validator_cpu_s", "finite non-negative number"
            )
        )
    if not isinstance(savings_basis, str) or savings_basis not in {
        "unmeasured",
        "caller-estimate",
        "measured",
    }:
        errors.append(
            ValidationIssue(
                "ERROR",
                "invalid_savings_basis",
                "savings_basis",
                "must be 'unmeasured', 'caller-estimate', or 'measured'",
            )
        )
    if not _is_finite_number(saved_cpu_s):
        errors.append(
            ValidationIssue(
                "ERROR", "invalid_numeric", "estimated_local_cpu_s_saved", "finite number"
            )
        )
    elif base_cpu_s is None:
        if savings_basis != "unmeasured":
            errors.append(
                ValidationIssue(
                    "ERROR",
                    "savings_basis_mismatch",
                    "savings_basis",
                    "must be 'unmeasured' when baseline_local_cpu_s is null",
                )
            )
        if float(saved_cpu_s) != 0.0:
            errors.append(
                ValidationIssue(
                    "ERROR",
                    "savings_math_mismatch",
                    "estimated_local_cpu_s_saved",
                    "must be 0.0 when baseline_local_cpu_s is null",
                )
            )
    elif not _is_finite_number(base_cpu_s) or float(base_cpu_s) < 0.0:
        errors.append(
            ValidationIssue(
                "ERROR",
                "invalid_numeric",
                "baseline_local_cpu_s",
                "must be null or finite non-negative number",
            )
        )
    elif _is_finite_number(val_cpu_s):
        expected_saved = float(base_cpu_s) - float(val_cpu_s)
        if not math.isfinite(expected_saved):
            errors.append(
                ValidationIssue(
                    "ERROR",
                    "non_finite_metric",
                    "estimated_local_cpu_s_saved",
                    "computed CPU savings delta must be finite (overflow/underflow)",
                )
            )
        elif abs(float(saved_cpu_s) - expected_saved) > 0.02:
            errors.append(
                ValidationIssue(
                    "ERROR",
                    "savings_math_mismatch",
                    "estimated_local_cpu_s_saved",
                    f"recorded {float(saved_cpu_s):.3f}s disagrees with "
                    f"baseline-validator {expected_saved:.3f}s",
                )
            )

    raw_caveats = receipt.get("caveats")
    caveat_texts: list[str] = []
    if isinstance(raw_caveats, list) and all(_is_non_empty_str(c) for c in raw_caveats):
        caveat_texts = [str(c).strip() for c in raw_caveats]
    if synthetic:
        corpus = " ".join(caveat_texts).lower()
        if not any(tok in corpus for tok in ("synthetic", "simulated", "fixture")):
            errors.append(
                ValidationIssue(
                    "ERROR",
                    "missing_synthetic_disclosure_caveat",
                    "caveats",
                    "synthetic Outrigger receipts must explicitly disclose "
                    "synthetic status in caveats",
                )
            )
        caveats.append(
            ValidationIssue(
                "CAVEAT",
                "synthetic_receipt",
                "synthetic",
                "Synthetic Outrigger round-trip fixture for offline verification demonstrations",
            )
        )

    # Canonical seal verification
    try:
        digest_ok, expected_digest, recorded_digest = verify_receipt_digest(
            receipt, digest_field="seal_sha256", allow_compact_compat=True
        )
    except (StrictJsonError, OverflowError, RecursionError) as exc:
        digest_ok, expected_digest, recorded_digest = False, "", ""
        errors.append(ValidationIssue("ERROR", "strict_json_error", "seal_sha256", str(exc)))
    else:
        if not digest_ok:
            errors.append(
                ValidationIssue(
                    "ERROR",
                    "seal_mismatch",
                    "seal_sha256",
                    f"seal_sha256 mismatch: expected {expected_digest}, got {recorded_digest!r}",
                )
            )

    opsec_findings = _scan_receipt_opsec(receipt, source_name)
    for finding in opsec_findings:
        errors.append(
            ValidationIssue(
                "ERROR",
                f"opsec_{finding.code}",
                "opsec",
                f"OPSEC leak detected ({finding.code}): {finding.detail}",
            )
        )

    summary: dict[str, Any] = {
        "kind": "outrigger_fork_validate",
        "task_id": str(task_id or ""),
        "repo": str(repo or ""),
        "verdict": str(verdict or ""),
        "reason": str(receipt.get("reason", "")),
        "pinned_base_sha": str(pinned_base_sha or ""),
        "candidate_sha": str(candidate_sha or ""),
        "tree_sha256": tree_sha,
        "diff_sha256": diff_sha,
        "inspection_clean": insp_clean,
        "violations_count": violations_count,
        "changed_paths_count": len(changed_paths),
        "sandbox_mode": sandbox_mode,
        "sandbox_network": sandbox_network,
        "tests_count": tests_count,
        "all_tests_passed": all_tests_passed and tests_count > 0,
        "external_references": 0,
        "explicit_caveats": caveat_texts,
    }
    _enforce_finite_summary(summary, errors)

    return ValidationResult(
        ok=len(errors) == 0,
        schema=OUTRIGGER_SCHEMA,
        receipt_id=str(task_id or "<unknown>"),
        digest_field="seal_sha256",
        digest_sha256=recorded_digest if digest_ok else expected_digest,
        synthetic=synthetic,
        errors=tuple(errors),
        caveats=tuple(caveats),
        opsec_findings=opsec_findings,
        summary=summary,
    )


def validate_ecosystem_receipt(
    receipt: dict[str, Any],
    *,
    source_name: str = "<memory>",
) -> ValidationResult:
    """Validate a normalized ``boylenet.ecosystem.receipt.v1`` receipt."""
    errors: list[ValidationIssue] = []
    caveats: list[ValidationIssue] = []

    missing = sorted(_ECOSYSTEM_REQUIRED_KEYS - set(receipt.keys()))
    for key in missing:
        errors.append(
            ValidationIssue("ERROR", "missing_field", key, f"required key {key!r} absent")
        )
    extra = sorted(set(receipt.keys()) - _ECOSYSTEM_REQUIRED_KEYS)
    for key in extra:
        errors.append(
            ValidationIssue("ERROR", "unexpected_field", key, f"unexpected key {key!r} disallowed")
        )

    if receipt.get("schema_version") != ECOSYSTEM_RECEIPT_SCHEMA:
        errors.append(
            ValidationIssue(
                "ERROR",
                "schema_mismatch",
                "schema_version",
                f"expected {ECOSYSTEM_RECEIPT_SCHEMA!r}",
            )
        )

    if not _is_iso_utc(receipt.get("timestamp_utc")):
        errors.append(
            ValidationIssue(
                "ERROR", "invalid_timestamp", "timestamp_utc", "must be ISO-8601 UTC string"
            )
        )

    synthetic = (
        bool(receipt.get("synthetic")) if isinstance(receipt.get("synthetic"), bool) else False
    )
    if not isinstance(receipt.get("synthetic"), bool):
        errors.append(ValidationIssue("ERROR", "invalid_type", "synthetic", "must be boolean"))
    elif synthetic:
        caveats.append(
            ValidationIssue(
                "CAVEAT",
                "synthetic_receipt",
                "synthetic",
                "Synthetic ecosystem receipt fixture; not a live cluster measurement",
            )
        )

    metrics = receipt.get("metrics")
    if not isinstance(metrics, dict):
        errors.append(ValidationIssue("ERROR", "invalid_type", "metrics", "must be a JSON object"))

    if "power_provenance" in receipt:
        _check_power_provenance_list(receipt["power_provenance"], errors)

    try:
        digest_ok, expected_digest, recorded_digest = verify_receipt_digest(
            receipt, digest_field="payload_sha256", allow_compact_compat=False
        )
    except (StrictJsonError, OverflowError, RecursionError) as exc:
        digest_ok, expected_digest, recorded_digest = False, "", ""
        errors.append(ValidationIssue("ERROR", "strict_json_error", "payload_sha256", str(exc)))
    else:
        if not digest_ok:
            errors.append(
                ValidationIssue(
                    "ERROR",
                    "digest_mismatch",
                    "payload_sha256",
                    f"payload_sha256 mismatch: expected {expected_digest}, got {recorded_digest!r}",
                )
            )

    opsec_findings = _scan_receipt_opsec(receipt, source_name)
    for finding in opsec_findings:
        errors.append(
            ValidationIssue(
                "ERROR",
                f"opsec_{finding.code}",
                "opsec",
                f"OPSEC leak detected ({finding.code}): {finding.detail}",
            )
        )

    receipt_id = str(receipt.get("receipt_id", "<unknown>"))
    summary: dict[str, Any] = {
        "kind": "ecosystem_receipt_v1",
        "receipt_id": receipt_id,
        "producer": str(receipt.get("producer", "")),
        "workload_id": str(receipt.get("workload_id", "")),
        "status": str(receipt.get("status", "")),
        "execution_mode": str(receipt.get("execution_mode", "")),
        "synthetic": synthetic,
    }
    _enforce_finite_summary(summary, errors)
    return ValidationResult(
        ok=len(errors) == 0,
        schema=ECOSYSTEM_RECEIPT_SCHEMA,
        receipt_id=receipt_id,
        digest_field="payload_sha256",
        digest_sha256=recorded_digest if digest_ok else expected_digest,
        synthetic=synthetic,
        errors=tuple(errors),
        caveats=tuple(caveats),
        opsec_findings=opsec_findings,
        summary=summary,
    )


def detect_receipt_schema(receipt: dict[str, Any]) -> str:
    """Detect the declared Boylenet receipt schema identifier."""
    sv = receipt.get("schema_version")
    if isinstance(sv, str) and sv:
        return sv
    sc = receipt.get("schema")
    if isinstance(sc, str) and sc:
        return sc
    return "<unknown>"


def validate_receipt(
    receipt: Any,
    *,
    source_name: str = "<memory>",
    require_caveats: bool = True,
) -> ValidationResult:
    """Auto-detect schema and run fail-closed receipt verification."""
    if not isinstance(receipt, dict):
        return ValidationResult(
            ok=False,
            schema="<invalid>",
            receipt_id="<invalid>",
            digest_field="",
            digest_sha256="",
            synthetic=False,
            errors=(
                ValidationIssue("ERROR", "invalid_root", "$", "receipt root must be a JSON object"),
            ),
            caveats=(),
            opsec_findings=(),
            summary={"kind": "invalid"},
        )

    try:
        _check_depth_iterative(receipt, max_depth=MAX_JSON_DEPTH)
    except StrictJsonError as exc:
        return ValidationResult(
            ok=False,
            schema="<invalid>",
            receipt_id="<invalid>",
            digest_field="",
            digest_sha256="",
            synthetic=False,
            errors=(ValidationIssue("ERROR", "strict_json_error", "$", str(exc)),),
            caveats=(),
            opsec_findings=(),
            summary={"kind": "invalid"},
        )

    schema = detect_receipt_schema(receipt)
    if schema == E35_SCHEMA_VERSION:
        return validate_e35_receipt(
            receipt, source_name=source_name, require_caveats=require_caveats
        )
    if schema == OUTRIGGER_SCHEMA:
        return validate_outrigger_receipt(receipt, source_name=source_name)
    if schema == ECOSYSTEM_RECEIPT_SCHEMA:
        return validate_ecosystem_receipt(receipt, source_name=source_name)

    return ValidationResult(
        ok=False,
        schema=schema,
        receipt_id=str(receipt.get("receipt_id") or receipt.get("task_id") or "<unknown>"),
        digest_field="",
        digest_sha256="",
        synthetic=False,
        errors=(
            ValidationIssue(
                "ERROR",
                "unsupported_schema",
                "schema",
                f"unsupported receipt schema {schema!r}",
            ),
        ),
        caveats=(),
        opsec_findings=_scan_receipt_opsec(receipt, source_name),
        summary={"kind": "unsupported"},
    )


def validate_receipt_file(
    path: Path,
    *,
    require_caveats: bool = True,
) -> tuple[dict[str, Any] | None, ValidationResult]:
    """Strictly load and validate a receipt JSON file from disk."""
    try:
        parsed, _ = load_json_file_strict(path)
    except StrictJsonError as exc:
        return None, ValidationResult(
            ok=False,
            schema="<unreadable>",
            receipt_id=path.name,
            digest_field="",
            digest_sha256="",
            synthetic=False,
            errors=(ValidationIssue("ERROR", "strict_json_error", "$", str(exc)),),
            caveats=(),
            opsec_findings=(),
            summary={"kind": "unreadable"},
        )
    result = validate_receipt(parsed, source_name=path.name, require_caveats=require_caveats)
    return (parsed if isinstance(parsed, dict) else None), result
