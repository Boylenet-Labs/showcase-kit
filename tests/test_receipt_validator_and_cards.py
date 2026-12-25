"""Tests for the zero-network receipt verifier, summary card generator, and CLI.

Covers strict RFC 8259/8785 canonical digesting, Turing SM75 E35 raw-vs-clock-adjusted
math & caveat enforcement, Outrigger fork-and-validate invariants, zero-network HTML
card round-trip verification (``external_references == 0`` and zero OPSEC leaks),
XSS neutralization, OPSEC scanner parity, and CLI exit contracts.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from boylenet_showcase import (
    CARD_BUNDLE_SCHEMA,
    E35_SCHEMA_VERSION,
    ECOSYSTEM_RECEIPT_SCHEMA,
    OUTRIGGER_SCHEMA,
    REQUIRED_CSP,
    CardGenerationError,
    StrictJsonError,
    build_synthetic_e35_receipt,
    build_synthetic_outrigger_receipt,
    canonical_compact_sha256,
    canonical_rfc8785_json,
    canonical_rfc8785_sha256,
    load_json_file_strict,
    loads_strict_json,
    render_summary_card,
    scan_html_external_references,
    scan_text_opsec,
    seal_receipt,
    validate_e35_receipt,
    validate_ecosystem_receipt,
    validate_outrigger_receipt,
    validate_receipt,
    validate_receipt_file,
    verify_summary_card,
    verify_summary_card_file,
)
from boylenet_showcase.cli import main as cli_main

KIT_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = KIT_ROOT / "fixtures"
E35_FIXTURE_PATH = FIXTURES_DIR / "e35_sm75_synthetic_receipt.json"
OUTRIGGER_FIXTURE_PATH = FIXTURES_DIR / "outrigger_fork_validate_synthetic_receipt.json"
DEMO_CARD_PATH = KIT_ROOT / "walkthrough" / "telemetry_summary_card.html"
TOUR_HTML_PATH = KIT_ROOT / "walkthrough" / "ecosystem_interactive_tour.html"
GATE_PATH = KIT_ROOT / "scripts" / "verify_opsec_gate.py"


def _load_gate() -> ModuleType:
    spec = importlib.util.spec_from_file_location("verify_opsec_gate_parity", GATE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _extract_js_json_const(html_text: str, const_name: str) -> dict[str, Any]:
    marker = f"const {const_name} = "
    idx = html_text.find(marker)
    assert idx != -1
    value, _ = json.JSONDecoder().raw_decode(html_text, idx + len(marker))
    assert isinstance(value, dict)
    return value


def _reseal_e35(receipt: dict[str, Any]) -> dict[str, Any]:
    return seal_receipt(receipt, digest_field="receipt_sha256")


def _reseal_outrigger(receipt: dict[str, Any]) -> dict[str, Any]:
    return seal_receipt(receipt, digest_field="seal_sha256")


# ---------------------------------------------------------------------------
# Strict RFC 8259 JSON & RFC 8785 canonical digest tests
# ---------------------------------------------------------------------------


def test_strict_json_rejects_duplicate_keys_nan_infinity_and_deep_nesting() -> None:
    with pytest.raises(StrictJsonError, match="Duplicate JSON object key"):
        loads_strict_json('{"a": 1, "a": 2}')

    for bad_const in ("NaN", "Infinity", "-Infinity"):
        with pytest.raises(StrictJsonError, match="Non-finite"):
            loads_strict_json(f'{{"x": {bad_const}}}')

    deep = "[" * 70 + "0" + "]" * 70
    with pytest.raises(StrictJsonError, match="nesting depth"):
        loads_strict_json(deep, max_depth=64)

    with pytest.raises(StrictJsonError, match="byte limit"):
        loads_strict_json('{"x": "abcdef"}', max_bytes=4)


def test_strict_json_file_rejects_symlinks(tmp_path: Path) -> None:
    real_file = tmp_path / "real.json"
    real_file.write_text('{"ok": true}\n', encoding="utf-8")
    link_file = tmp_path / "link.json"
    link_file.symlink_to(real_file)

    parsed, digest = load_json_file_strict(real_file)
    assert parsed == {"ok": True}
    assert len(digest) == 64

    with pytest.raises(StrictJsonError, match="Cannot safely open"):
        load_json_file_strict(link_file)


def test_rfc8785_whole_float_normalization_and_determinism() -> None:
    a = {"b": 1.0, "a": -0.0, "c": [2.0, 2.5]}
    b = {"a": 0, "b": 1, "c": [2, 2.5]}
    assert canonical_rfc8785_json(a) == canonical_rfc8785_json(b)
    assert canonical_rfc8785_sha256(a) == canonical_rfc8785_sha256(b)


# ---------------------------------------------------------------------------
# Turing SM75 E35 Receipt Validator tests
# ---------------------------------------------------------------------------


def test_e35_synthetic_fixture_validates_with_expected_audit_caveats() -> None:
    receipt = build_synthetic_e35_receipt()
    res = validate_receipt(receipt)
    assert res.ok is True
    assert res.schema == E35_SCHEMA_VERSION
    assert res.synthetic is True
    assert res.errors == ()
    assert res.opsec_findings == ()
    assert res.summary["any_non_conservative_clock"] is True
    assert res.summary["any_clock_adjusted_regression"] is True
    caveat_codes = {c.code for c in res.caveats}
    assert "non_conservative_clock" in caveat_codes
    assert "clock_adjusted_regression" in caveat_codes
    assert "synthetic_or_simulated_receipt" in caveat_codes


def test_e35_measured_receipt_supports_compact_json_digest_compat() -> None:
    receipt = build_synthetic_e35_receipt()
    receipt["synthetic"] = False
    receipt["simulation_only"] = False
    # Make all rows clock-conservative and >= 1.0x for a clean measured baseline case.
    for row in receipt["attn_only_ablation"]:
        row["ours_sm_mhz"] = row["sdpa_sm_mhz"]
        row["ours_int8kv_ms"] = round(row["sdpa_fp16_ms"] / 1.5, 4)
        row["raw_speedup_x"] = round(row["sdpa_fp16_ms"] / row["ours_int8kv_ms"], 4)
        row["clock_adj_speedup_x"] = row["raw_speedup_x"]
    for row in receipt["full_layer_results"]:
        m_val = row["M_draft_tokens"]
        row["unified_sm_mhz_avg"] = row["eager_sm_mhz_avg"]
        row["unified_layer_ms"] = round(row["eager_layer_ms"] / 1.5, 4)
        row["raw_speedup_x"] = round(row["eager_layer_ms"] / row["unified_layer_ms"], 4)
        row["clock_adj_speedup_x"] = row["raw_speedup_x"]
        row["unified_32L_tok_s"] = round(m_val / (32.0 * row["unified_layer_ms"] / 1000.0), 2)
        e_mj = (row["eager_avg_w"] * 32.0 * row["eager_layer_ms"]) / m_val
        u_mj = (row["unified_avg_w"] * 32.0 * row["unified_layer_ms"]) / m_val
        row["eager_mj_per_tok_32L"] = round(e_mj, 2)
        row["unified_mj_per_tok_32L"] = round(u_mj, 2)
        row["energy_delta_pct"] = round(((u_mj - e_mj) / e_mj) * 100.0, 2)
        row["clock_conservative"] = True
    receipt["caveats"] = [
        "All rows verified clock-conservative (SM MHz delta <= 5 MHz).",
        "NVML board wattage excludes AC/PSU wall overhead (includes_wall_overhead=false).",
        "32L throughput and energy are single-layer extrapolations.",
    ]
    body = {k: v for k, v in receipt.items() if k != "receipt_sha256"}
    receipt["receipt_sha256"] = canonical_compact_sha256(body)

    res = validate_e35_receipt(receipt)
    assert res.ok is True
    assert res.synthetic is False
    assert res.summary["any_non_conservative_clock"] is False
    assert res.summary["any_clock_adjusted_regression"] is False


def test_e35_detects_clock_inflation_reversal_caveat() -> None:
    receipt = build_synthetic_e35_receipt()
    # Engineer M=4 where raw_speedup_x = 1.05x (>1.0) but +15% boost drops clock_adj < 1.0x!
    row = receipt["attn_only_ablation"][2]
    row["sdpa_fp16_ms"] = 2.1000
    row["ours_int8kv_ms"] = 2.0000
    row["sdpa_sm_mhz"] = 1000.0
    row["ours_sm_mhz"] = 1150.0
    row["raw_speedup_x"] = round(2.1 / 2.0, 4)
    row["clock_adj_speedup_x"] = round((2.1 / 2.0) * (1000.0 / 1150.0), 4)
    sealed = _reseal_e35(receipt)

    res = validate_e35_receipt(sealed)
    assert res.ok is True
    assert res.summary["any_clock_inflation_reversal"] is True
    assert any(c.code == "clock_inflation_reversal" for c in res.caveats)


@pytest.mark.parametrize(
    ("mutator_name", "expected_code"),
    [
        ("tamper_digest", "digest_mismatch"),
        ("tamper_raw_speedup", "raw_speedup_math_mismatch"),
        ("tamper_clock_adj", "clock_adj_math_mismatch"),
        ("lie_clock_conservative", "clock_conservative_mismatch"),
        ("tamper_32l_tok_s", "throughput_math_mismatch"),
        ("tamper_energy_mj", "energy_math_mismatch"),
        ("tamper_energy_delta", "energy_delta_math_mismatch"),
        ("nonzero_watt_credit", "speculative_watt_credit_forbidden"),
        ("wrong_sm_arch", "compute_capability_mismatch"),
        ("broken_gqa_ratio", "gqa_ratio_invalid"),
        ("low_cosine_control", "cosine_below_floor"),
        ("high_abs_err_control", "abs_err_out_of_bounds"),
        ("silicon_wall_lie", "silicon_wall_overhead_violation"),
        ("missing_caveats", "missing_explicit_caveats"),
        ("missing_clock_caveat", "missing_clock_caveat"),
        ("missing_power_caveat", "missing_power_provenance_caveat"),
        ("missing_32l_caveat", "missing_layer_projection_caveat"),
        ("missing_synthetic_caveat", "missing_synthetic_disclosure_caveat"),
        ("missing_regression_caveat", "missing_regression_disclosure_caveat"),
        ("extra_top_key", "unexpected_field"),
        ("opsec_private_ip", "opsec_private_ipv4"),
        ("opsec_home_path", "opsec_user_home_path"),
    ],
)
def test_e35_fail_closed_negative_controls(mutator_name: str, expected_code: str) -> None:
    receipt = build_synthetic_e35_receipt()
    reseal = True

    if mutator_name == "tamper_digest":
        receipt["receipt_sha256"] = "0" * 64
        reseal = False
    elif mutator_name == "tamper_raw_speedup":
        receipt["attn_only_ablation"][0]["raw_speedup_x"] = 9.9999
    elif mutator_name == "tamper_clock_adj":
        receipt["full_layer_results"][2]["clock_adj_speedup_x"] = 2.0000
    elif mutator_name == "lie_clock_conservative":
        # M=4 has unified_sm_mhz_avg=1185 > eager_sm_mhz_avg=1065 (+120 MHz)
        receipt["full_layer_results"][2]["clock_conservative"] = True
    elif mutator_name == "tamper_32l_tok_s":
        receipt["full_layer_results"][0]["unified_32L_tok_s"] = 999.99
    elif mutator_name == "tamper_energy_mj":
        receipt["full_layer_results"][0]["unified_mj_per_tok_32L"] = 1.00
    elif mutator_name == "tamper_energy_delta":
        receipt["full_layer_results"][0]["energy_delta_pct"] = -99.99
    elif mutator_name == "nonzero_watt_credit":
        receipt["fleet_watt_credit_w"] = 12.5
    elif mutator_name == "wrong_sm_arch":
        receipt["hardware"]["compute_capability"] = [8, 0]
    elif mutator_name == "broken_gqa_ratio":
        receipt["model_config"]["h_kv"] = 7
    elif mutator_name == "low_cosine_control":
        receipt["positive_controls"]["cuda_mshared_attn_m2_cos"] = 0.94
    elif mutator_name == "high_abs_err_control":
        receipt["positive_controls"]["cuda_mshared_attn_m2_max_abs_err"] = 0.25
    elif mutator_name == "silicon_wall_lie":
        receipt["power_provenance"][0]["includes_wall_overhead"] = True
    elif mutator_name == "missing_caveats":
        receipt["caveats"] = []
    elif mutator_name == "missing_clock_caveat":
        receipt["caveats"] = [c for c in receipt["caveats"] if "clock" not in c.lower()]
    elif mutator_name == "missing_power_caveat":
        receipt["caveats"] = [c for c in receipt["caveats"] if "nvml" not in c.lower()]
    elif mutator_name == "missing_32l_caveat":
        receipt["caveats"] = [c for c in receipt["caveats"] if "32l" not in c.lower()]
    elif mutator_name == "missing_synthetic_caveat":
        receipt["caveats"] = [c for c in receipt["caveats"] if "synthetic" not in c.lower()]
    elif mutator_name == "missing_regression_caveat":
        receipt["caveats"] = [c for c in receipt["caveats"] if "regression" not in c.lower()]
    elif mutator_name == "extra_top_key":
        receipt["unreviewed_bonus_field"] = "nope"
    elif mutator_name == "opsec_private_ip":
        receipt["notes"] = "leaked host " + ".".join(["10", "0", "4", "12"])
    elif mutator_name == "opsec_home_path":
        receipt["notes"] = "dir=/" + "home" + "/alice/work"

    candidate = _reseal_e35(receipt) if reseal else receipt
    res = validate_e35_receipt(candidate)
    assert res.ok is False
    codes = {e.code for e in res.errors}
    assert expected_code in codes, f"{mutator_name}: expected {expected_code}, got {codes}"


# ---------------------------------------------------------------------------
# Outrigger Fork-and-Validate Receipt Validator tests
# ---------------------------------------------------------------------------


def test_outrigger_synthetic_pass_blocked_and_could_not_look_variants() -> None:
    pass_rec = build_synthetic_outrigger_receipt()
    res_pass = validate_receipt(pass_rec)
    assert res_pass.ok is True
    assert res_pass.schema == OUTRIGGER_SCHEMA
    assert res_pass.summary["verdict"] == "PASS"
    assert res_pass.summary["external_references"] == 0
    assert res_pass.opsec_findings == ()

    # PASS variant with explicit skipped count remains valid when failed == 0 and total > 0
    pass_with_skipped = copy.deepcopy(pass_rec)
    pass_with_skipped["tests"][0]["skipped"] = 2
    res_skipped = validate_outrigger_receipt(_reseal_outrigger(pass_with_skipped))
    assert res_skipped.ok is True
    assert res_skipped.summary["verdict"] == "PASS"

    # FAIL variant with consistent non-zero exit_code and failed > 0
    fail_rec = copy.deepcopy(pass_rec)
    fail_rec["tests"][0]["exit_code"] = 1
    fail_rec["tests"][0]["passed"] = 107
    fail_rec["tests"][0]["failed"] = 1
    fail_rec["verdict"] = "FAIL"
    fail_rec["reason"] = "1 acceptance test failed in isolated sandbox"
    res_fail = validate_outrigger_receipt(_reseal_outrigger(fail_rec))
    assert res_fail.ok is True
    assert res_fail.summary["verdict"] == "FAIL"

    # BLOCKED variant (forbidden CI workflow path caught cleanly by diff inspection)
    blocked = copy.deepcopy(pass_rec)
    blocked["inspection"]["changed_paths"] = [".github/workflows/ci.yml"]
    blocked["inspection"]["violations"] = [
        {"code": "forbidden_workflow_path", "path": ".github/workflows/ci.yml", "detail": "blocked"}
    ]
    blocked["inspection"]["clean"] = False
    blocked["acceptance_paths_changed"] = []
    blocked["sandbox"] = {"mode": "none", "network": "not-run"}
    blocked["tests"] = []
    blocked["verdict"] = "BLOCKED"
    blocked["reason"] = "forbidden_workflow_path"
    blocked["baseline_local_cpu_s"] = None
    blocked["savings_basis"] = "unmeasured"
    blocked["estimated_local_cpu_s_saved"] = 0.0
    res_blocked = validate_outrigger_receipt(_reseal_outrigger(blocked))
    assert res_blocked.ok is True
    assert res_blocked.summary["verdict"] == "BLOCKED"

    # COULD_NOT_LOOK variant (inspection is null)
    cnl = copy.deepcopy(blocked)
    cnl["inspection"] = None
    cnl["verdict"] = "COULD_NOT_LOOK"
    cnl["reason"] = "bwrap unavailable in test host"
    res_cnl = validate_outrigger_receipt(_reseal_outrigger(cnl))
    assert res_cnl.ok is True
    assert res_cnl.summary["verdict"] == "COULD_NOT_LOOK"


@pytest.mark.parametrize(
    ("mutator_name", "expected_code"),
    [
        ("tamper_seal", "seal_mismatch"),
        ("pass_with_dirty_inspection", "verdict_contradiction"),
        ("clean_with_violations", "clean_flag_contradiction"),
        ("clean_with_workflow_path", "forbidden_ci_path_marked_clean"),
        ("path_traversal", "unsafe_changed_path"),
        ("pass_host_network", "network_isolated_pass_required"),
        ("pass_unsandboxed", "unsandboxed_pass_forbidden"),
        ("secret_env_key", "secret_env_key_exposed"),
        ("pass_failing_test", "verdict_contradiction"),
        ("pass_failed_count_zero_exit", "test_count_contradiction"),
        ("fail_verdict_failed_count_zero_exit", "test_count_contradiction"),
        ("negative_passed_count", "invalid_test_count"),
        ("negative_failed_count", "invalid_test_count"),
        ("bool_skipped_count", "invalid_test_count"),
        ("zero_total_counts_on_zero_exit", "empty_test_counts"),
        ("nonzero_external_refs", "external_references_nonzero"),
        ("savings_math_wrong", "savings_math_mismatch"),
        ("null_baseline_wrong_basis", "savings_basis_mismatch"),
        ("opsec_home_source", "opsec_user_home_path"),
        ("opsec_email_notes", "opsec_email_address"),
    ],
)
def test_outrigger_fail_closed_negative_controls(mutator_name: str, expected_code: str) -> None:
    receipt = build_synthetic_outrigger_receipt()
    reseal = True

    if mutator_name == "tamper_seal":
        receipt["seal_sha256"] = "f" * 64
        reseal = False
    elif mutator_name == "pass_with_dirty_inspection":
        receipt["inspection"]["clean"] = False
        receipt["inspection"]["violations"] = [{"code": "binary_blob", "path": "a.bin"}]
    elif mutator_name == "clean_with_violations":
        receipt["inspection"]["violations"] = [{"code": "binary_blob", "path": "a.bin"}]
    elif mutator_name == "clean_with_workflow_path":
        receipt["inspection"]["changed_paths"].append(".github/workflows/release.yml")
    elif mutator_name == "path_traversal":
        receipt["inspection"]["changed_paths"].append("../outside.py")
    elif mutator_name == "pass_host_network":
        receipt["sandbox"]["network"] = "host"
    elif mutator_name == "pass_unsandboxed":
        receipt["sandbox"]["mode"] = "none"
    elif mutator_name == "secret_env_key":
        receipt["env_keys"].append("GITHUB_TOKEN")
    elif mutator_name == "pass_failing_test":
        receipt["tests"][0]["exit_code"] = 1
    elif mutator_name == "pass_failed_count_zero_exit":
        receipt["tests"][0]["failed"] = 1
    elif mutator_name == "fail_verdict_failed_count_zero_exit":
        receipt["verdict"] = "FAIL"
        receipt["tests"][0]["failed"] = 1
    elif mutator_name == "negative_passed_count":
        receipt["tests"][0]["passed"] = -1
    elif mutator_name == "negative_failed_count":
        receipt["tests"][0]["failed"] = -1
    elif mutator_name == "bool_skipped_count":
        receipt["tests"][0]["skipped"] = True
    elif mutator_name == "zero_total_counts_on_zero_exit":
        receipt["tests"][0]["passed"] = 0
        receipt["tests"][0]["failed"] = 0
        receipt["tests"][0]["skipped"] = 0
    elif mutator_name == "nonzero_external_refs":
        receipt["external_references"] = 1
    elif mutator_name == "savings_math_wrong":
        receipt["estimated_local_cpu_s_saved"] = 999.0
    elif mutator_name == "null_baseline_wrong_basis":
        receipt["baseline_local_cpu_s"] = None
        receipt["estimated_local_cpu_s_saved"] = 0.0
    elif mutator_name == "opsec_home_source":
        receipt["source"] = "/" + "home" + "/alice/repo"
    elif mutator_name == "opsec_email_notes":
        receipt["notes"] = "contact " + "alice" + "@" + "example" + ".org"

    candidate = _reseal_outrigger(receipt) if reseal else receipt
    res = validate_outrigger_receipt(candidate)
    assert res.ok is False
    codes = {e.code for e in res.errors}
    assert expected_code in codes, f"{mutator_name}: expected {expected_code}, got {codes}"


def test_outrigger_rejects_failed_test_count_on_pass_with_zero_exit() -> None:
    """Regression control: mutating tests[0]['failed'] = 1 with exit_code=0 & PASS fails."""
    receipt = build_synthetic_outrigger_receipt()
    receipt["tests"][0]["exit_code"] = 0
    receipt["tests"][0]["failed"] = 1
    receipt["verdict"] = "PASS"
    res = validate_outrigger_receipt(_reseal_outrigger(receipt))
    assert res.ok is False
    codes = {e.code for e in res.errors}
    assert "test_count_contradiction" in codes
    assert "verdict_contradiction" in codes


# ---------------------------------------------------------------------------
# Ecosystem v1 receipt validation against walkthrough tour examples
# ---------------------------------------------------------------------------


def test_ecosystem_validator_verifies_walkthrough_receipts_and_rejects_wall_lie() -> None:
    html_text = TOUR_HTML_PATH.read_text(encoding="utf-8")
    receipts = _extract_js_json_const(html_text, "RECEIPTS")
    for key in ("triad", "grid", "multipath"):
        data = receipts[key]["data"]
        res = validate_receipt(data)
        assert res.ok is True, f"{key} failed: {res.errors}"
        assert res.schema == ECOSYSTEM_RECEIPT_SCHEMA

    bad_triad = copy.deepcopy(receipts["triad"]["data"])
    bad_triad["power_provenance"][0]["includes_wall_overhead"] = True
    bad_triad = seal_receipt(bad_triad, digest_field="payload_sha256")
    bad_res = validate_ecosystem_receipt(bad_triad)
    assert bad_res.ok is False
    assert any(e.code == "silicon_wall_overhead_violation" for e in bad_res.errors)


# ---------------------------------------------------------------------------
# Interactive Telemetry Summary Card Generator & Round-Trip Verification
# ---------------------------------------------------------------------------


def test_summary_card_roundtrip_e35_and_outrigger_zero_external_refs_and_opsec() -> None:
    e35 = build_synthetic_e35_receipt()
    outrigger = build_synthetic_outrigger_receipt()

    html_doc, gen_report = render_summary_card(
        [e35, outrigger],
        title="Boylenet-Labs Round-Trip Telemetry Card",
    )
    assert gen_report.ok is True
    assert gen_report.external_references == 0
    assert gen_report.opsec_findings_count == 0
    assert gen_report.csp_valid is True
    assert gen_report.receipt_count == 2
    assert gen_report.contains_synthetic is True

    # Independent round-trip verification against source receipts
    rt_report = verify_summary_card(html_doc, expected_receipts=[e35, outrigger])
    assert rt_report.ok is True
    assert rt_report.external_references == 0
    assert rt_report.opsec_findings_count == 0
    assert rt_report.bundle_sha256 == gen_report.bundle_sha256
    assert rt_report.html_sha256 == gen_report.html_sha256
    assert CARD_BUNDLE_SCHEMA in html_doc
    assert REQUIRED_CSP in html_doc

    # Interactive controls present
    for control_marker in (
        'id="theme-toggle"',
        'id="e35-0-mode-both"',
        'id="e35-0-mode-clk"',
        'id="e35-0-table-full"',
        'id="e35-0-table-attn"',
        'data-m-filter="16"',
        'data-out-tab="1"',
        'id="toggle-raw-bundle"',
    ):
        assert control_marker in html_doc

    # Cross-check generated HTML against the repo's standalone OPSEC gate script!
    gate = _load_gate()
    assert gate.scan_text(html_doc, rel_path="card.html", is_html=True) == []


def test_summary_card_neutralizes_xss_script_breakout_and_roundtrips_cleanly() -> None:
    outrigger = build_synthetic_outrigger_receipt()
    xss_payload = "</script><img src=x onerror=alert(1)><!--"
    outrigger["reason"] = f"Verified clean with literal {xss_payload}"
    outrigger["notes"] = f"Safe test note containing {xss_payload}"
    outrigger = _reseal_outrigger(outrigger)

    html_doc, report = render_summary_card(
        [outrigger],
        title="Card Title </title><script>alert(1)</script>",
    )
    assert report.ok is True
    assert report.external_references == 0
    assert report.opsec_findings_count == 0
    # Unescaped raw HTML injection must never appear in the rendered HTML
    assert "<img src=x onerror=alert(1)>" not in html_doc
    assert "</title><script>alert(1)</script>" not in html_doc
    assert "&lt;/script&gt;&lt;img src=x onerror=alert(1)&gt;" in html_doc
    assert "&lt;/title&gt;&lt;script&gt;alert(1)&lt;/script&gt;" in html_doc
    assert "\\u003c/script\\u003e" in html_doc

    # Round-trip extraction recovers the exact original strings
    rt = verify_summary_card(html_doc, expected_receipts=[outrigger])
    assert rt.ok is True


def test_summary_card_generator_refuses_invalid_or_external_url_receipts() -> None:
    with pytest.raises(CardGenerationError, match="At least one verified receipt"):
        render_summary_card([])

    # Receipt containing a public https URL cannot be embedded in a zero-network HTML card
    outrigger = build_synthetic_outrigger_receipt()
    outrigger["source"] = "ht" + "tps://github.com/Boylenet-Labs/showcase-kit"
    outrigger = _reseal_outrigger(outrigger)
    assert validate_outrigger_receipt(outrigger).ok is True
    with pytest.raises(CardGenerationError, match="external_references"):
        render_summary_card([outrigger])

    # Receipt with missing caveats is refused fail-closed
    bad_e35 = build_synthetic_e35_receipt()
    bad_e35["caveats"] = []
    bad_e35 = _reseal_e35(bad_e35)
    with pytest.raises(CardGenerationError, match="invalid receipt"):
        render_summary_card([bad_e35])


@pytest.mark.parametrize(
    ("tamper_kind", "expect_ext_gt0", "expect_opsec_gt0"),
    [
        ("inject_https_link", True, True),
        ("inject_fetch_api", True, False),
        ("inject_xhr_api", True, False),
        ("inject_iframe", True, False),
        ("inject_css_import", True, False),
        ("weaken_csp", False, False),
        ("inject_private_ip", False, True),
        ("tamper_bundle_json", False, False),
    ],
)
def test_verify_summary_card_detects_every_tamper_and_external_ref_class(
    tamper_kind: str,
    expect_ext_gt0: bool,
    expect_opsec_gt0: bool,
) -> None:
    html_doc, _ = render_summary_card([build_synthetic_outrigger_receipt()])

    if tamper_kind == "inject_https_link":
        bad_url = "ht" + "tps://cdn.example.invalid/font.css"
        tampered = html_doc.replace("</head>", f'<link rel="stylesheet" href="{bad_url}"/></head>')
    elif tamper_kind == "inject_fetch_api":
        tampered = html_doc.replace('"use strict";', '"use strict"; fe' + 'tch("/api");')
    elif tamper_kind == "inject_xhr_api":
        tampered = html_doc.replace('"use strict";', '"use strict"; new XMLHttpRequest();')
    elif tamper_kind == "inject_iframe":
        tampered = html_doc.replace("</body>", '<iframe src="#local"></iframe></body>')
    elif tamper_kind == "inject_css_import":
        tampered = html_doc.replace("</style>", '@import "local.css";</style>')
    elif tamper_kind == "weaken_csp":
        tampered = html_doc.replace("default-src 'none'", "default-src *")
    elif tamper_kind == "inject_private_ip":
        bad_ip = ".".join(["192", "168", "1", "42"])
        tampered = html_doc.replace("</body>", f"<!-- {bad_ip} --></body>")
    else:
        tampered = html_doc.replace("outrigger-roundtrip-demo-01", "outrigger-roundtrip-tampered")

    report = verify_summary_card(tampered)
    assert report.ok is False
    if expect_ext_gt0:
        assert report.external_references > 0
        assert len(scan_html_external_references(tampered)) > 0
    if expect_opsec_gt0:
        assert report.opsec_findings_count > 0


@pytest.mark.parametrize(
    ("mutation_name", "old_fragment", "new_fragment"),
    [
        ("visible_table_speedup", "<strong>1.7975x</strong>", "<strong>99.9999x</strong>"),
        ("visible_svg_bar_label", "1.80x clk-adj</text>", "99.99x clk-adj</text>"),
        (
            "visible_synthetic_badge",
            "SYNTHETIC FIXTURE (NOT LIVE SILICON)",
            "MEASURED SILICON RECEIPT",
        ),
        (
            "hide_caveat_box_css",
            ".caveat-box { border-left: 4px solid var(--warn); }",
            ".caveat-box { display: none; }",
        ),
    ],
)
def test_verify_summary_card_rejects_visible_html_tampering_outside_json_bundle(
    mutation_name: str,
    old_fragment: str,
    new_fragment: str,
) -> None:
    """Regression control: mutating visible DOM/table/SVG outside JSON script tag is rejected."""
    e35 = build_synthetic_e35_receipt()
    outrigger = build_synthetic_outrigger_receipt()
    html_doc, gen_report = render_summary_card(
        [e35, outrigger],
        title="Boylenet-Labs E35 + Outrigger Verified Telemetry Summary Card",
    )
    assert gen_report.ok is True

    marker = '<script id="boylenet-telemetry-bundle" type="application/json">'
    before_bundle, sep, bundle_and_after = html_doc.partition(marker)
    assert sep == marker
    assert old_fragment in before_bundle, f"{mutation_name}: expected {old_fragment!r} before JSON"

    tampered = before_bundle.replace(old_fragment, new_fragment, 1) + sep + bundle_and_after
    assert tampered != html_doc

    report = verify_summary_card(tampered, expected_receipts=[e35, outrigger])
    assert report.ok is False, f"{mutation_name}: visible HTML tampering must be rejected"
    assert report.external_references == 0
    assert report.opsec_findings_count == 0
    assert report.csp_valid is True
    assert any("rendered HTML diverges" in err for err in report.errors), report.errors


def test_verify_summary_card_rejects_resealed_tampered_bundle_metadata() -> None:
    """Even re-sealing bundle_sha256 after mutating verification metadata fails canonical check."""
    outrigger = build_synthetic_outrigger_receipt()
    html_doc, _ = render_summary_card([outrigger])

    marker = '<script id="boylenet-telemetry-bundle" type="application/json">\n'
    end_marker = "\n  </script>"
    start = html_doc.index(marker) + len(marker)
    end = html_doc.index(end_marker, start)
    bundle = json.loads(html_doc[start:end])
    bundle["verifications"][0]["caveat_count"] = 999
    resealed = seal_receipt(bundle, digest_field="bundle_sha256")
    re_embedded = json.dumps(resealed, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False)
    tampered = html_doc[:start] + re_embedded + html_doc[end:]

    report = verify_summary_card(tampered)
    assert report.ok is False
    assert any("diverges" in err for err in report.errors), report.errors


# ---------------------------------------------------------------------------
# Bundled fixtures, pre-rendered demo card, OPSEC parity, and CLI tests
# ---------------------------------------------------------------------------


def test_bundled_fixtures_and_prerendered_telemetry_card_verify_cleanly() -> None:
    e35_disk, e35_res = validate_receipt_file(E35_FIXTURE_PATH)
    out_disk, out_res = validate_receipt_file(OUTRIGGER_FIXTURE_PATH)
    assert e35_disk is not None and e35_res.ok is True
    assert out_disk is not None and out_res.ok is True

    assert canonical_rfc8785_json(e35_disk) == canonical_rfc8785_json(build_synthetic_e35_receipt())
    assert canonical_rfc8785_json(out_disk) == canonical_rfc8785_json(
        build_synthetic_outrigger_receipt()
    )
    assert (
        out_disk["acceptance_tests_sha256"]
        != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )

    card_report = verify_summary_card_file(
        DEMO_CARD_PATH,
        expected_receipts=[e35_disk, out_disk],
    )
    assert card_report.ok is True
    assert card_report.external_references == 0
    assert card_report.opsec_findings_count == 0
    assert card_report.csp_valid is True
    assert card_report.receipt_count == 2


def test_opsec_scanner_parity_with_verify_opsec_gate_script() -> None:
    gate = _load_gate()
    samples = [
        ("ip", "addr=" + ".".join(["10", "0", "9", "8"]), False, False),
        ("ipv6", "addr=" + "fd" + "00::1", False, False),
        ("home", "p=/" + "home" + "/alice/x", False, False),
        ("email", "m=" + "bob" + "@" + "example" + ".org", False, False),
        ("token", "t=" + "gh" + "p_" + "A" * 24, False, False),
        ("tag", "node " + "J4" + "R8" + "P3" + "Q ok", False, False),
        ("clean", "RFC8259 RFC8785 NPU3720 SM75 IEC MiB / 1024", False, False),
    ]
    for name, sample, is_html, is_svg in samples:
        gate_codes = {
            f.code for f in gate.scan_text(sample, rel_path=name, is_html=is_html, is_svg=is_svg)
        }
        lib_codes = {
            f.code for f in scan_text_opsec(sample, rel_path=name, is_html=is_html, is_svg=is_svg)
        }
        assert lib_codes == gate_codes, f"OPSEC parity mismatch for {name}"


def test_cli_verify_render_verify_card_and_demo_roundtrip(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. verify --json
    rc_v = cli_main(["verify", "--json", str(E35_FIXTURE_PATH), str(OUTRIGGER_FIXTURE_PATH)])
    assert rc_v == 0
    v_payload = json.loads(capsys.readouterr().out)
    assert v_payload["status"] == "PASS"
    assert v_payload["receipt_count"] == 2

    # 2. render-card --verify-roundtrip --json
    out_html = tmp_path / "summary_card.html"
    rc_r = cli_main(
        [
            "render-card",
            str(E35_FIXTURE_PATH),
            str(OUTRIGGER_FIXTURE_PATH),
            "-o",
            str(out_html),
            "--verify-roundtrip",
            "--json",
        ]
    )
    assert rc_r == 0
    r_payload = json.loads(capsys.readouterr().out)
    assert r_payload["status"] == "PASS"
    assert r_payload["verification"]["external_references"] == 0
    assert r_payload["verification"]["opsec_findings_count"] == 0

    # 3. verify-card --expected-receipt --json
    rc_vc = cli_main(
        [
            "verify-card",
            str(out_html),
            "--expected-receipt",
            str(E35_FIXTURE_PATH),
            "--expected-receipt",
            str(OUTRIGGER_FIXTURE_PATH),
            "--json",
        ]
    )
    assert rc_vc == 0
    vc_payload = json.loads(capsys.readouterr().out)
    assert vc_payload["status"] == "PASS"
    assert vc_payload["verification"]["external_references"] == 0

    # 4. demo-roundtrip --json
    demo_html = tmp_path / "demo_card.html"
    rc_d = cli_main(["demo-roundtrip", "--out-html", str(demo_html), "--json"])
    assert rc_d == 0
    d_payload = json.loads(capsys.readouterr().out)
    assert d_payload["status"] == "PASS"
    assert d_payload["verification"]["external_references"] == 0
    assert demo_html.is_file()

    # 5. CLI refuses tampered receipt file with exit code 1
    bad_file = tmp_path / "bad_e35.json"
    bad_e35 = build_synthetic_e35_receipt()
    bad_e35["fleet_watt_credit_w"] = 5.0
    bad_file.write_text(json.dumps(_reseal_e35(bad_e35), allow_nan=False), encoding="utf-8")
    rc_bad = cli_main(["verify", "--json", str(bad_file)])
    assert rc_bad == 1
    bad_out = json.loads(capsys.readouterr().out)
    assert bad_out["status"] == "FAIL"

    # 6. CLI refuses symlink output target
    symlink_html = tmp_path / "link_out.html"
    symlink_html.symlink_to(out_html)
    rc_sym = cli_main(
        [
            "render-card",
            str(OUTRIGGER_FIXTURE_PATH),
            "-o",
            str(symlink_html),
        ]
    )
    assert rc_sym != 0
    _ = capsys.readouterr()


# ---------------------------------------------------------------------------
# Regression tests for decoded OPSEC scanning, card honesty, and hostile JSON
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("case_name", "notes_value", "expected_code"),
    [
        (
            "home_path_after_newline",
            "ok\n/" + "home" + "/alice/work",
            "opsec_user_home_path",
        ),
        (
            "github_token_after_newline",
            "ok\n" + "gh" + "p_" + "A" * 24,
            "opsec_token_github",
        ),
        (
            "aws_key_after_tab",
            "ok\t" + "AK" + "IA" + "0" * 16,
            "opsec_token_aws",
        ),
        (
            "windows_user_path_backslashes",
            "dir=C:\\" + "Users" + "\\alice\\doc",
            "opsec_windows_user_path",
        ),
        (
            "cookie_header_own_line",
            "trace\n" + "Coo" + "kie: " + "session=" + "abcdef1234567890",
            "opsec_cookie_header",
        ),
        (
            "password_quoted_assignment",
            "pass" + 'word="' + "s3cr3tValu3_1234" + '"',
            "opsec_secret_assignment",
        ),
        (
            "serial_number_quoted",
            "serial" + '_number: "' + "B7" + "K9" + "X2" + 'M"',
            "opsec_labeled_serial_or_tag",
        ),
    ],
)
def test_opsec_gate_catches_decoded_escaped_leaks_in_receipt_notes(
    case_name: str,
    notes_value: str,
    expected_code: str,
) -> None:
    """Decoded strings, newlines, tabs, backslashes, and quotes in notes fail closed."""
    receipt = build_synthetic_outrigger_receipt()
    receipt["notes"] = notes_value
    sealed = _reseal_outrigger(receipt)

    # Round-trip through strict JSON serialization just like on-disk verification.
    parsed = loads_strict_json(json.dumps(sealed, allow_nan=False))
    res = validate_outrigger_receipt(parsed)
    assert res.ok is False, f"{case_name}: expected OPSEC rejection"
    codes = {e.code for e in res.errors}
    assert expected_code in codes, f"{case_name}: expected {expected_code}, got {codes}"

    with pytest.raises(CardGenerationError):
        render_summary_card([parsed])


@pytest.mark.parametrize(
    ("pair_key", "pair_value", "expected_code"),
    [
        ("pass" + "word", "s3cr3tValu3_1234", "opsec_secret_assignment"),
        ("api" + "_key", "k" * 16, "opsec_secret_assignment"),
        ("serial" + "_number", "B7" + "K9" + "X2" + "M", "opsec_labeled_serial_or_tag"),
        ("Coo" + "kie", "session=" + "abcdef1234567890", "opsec_cookie_header"),
    ],
)
def test_opsec_gate_catches_secret_json_dict_pairs(
    pair_key: str,
    pair_value: str,
    expected_code: str,
) -> None:
    """JSON dict pairs like {"password": "..."} and {"api_key": "..."} fail closed."""
    receipt = build_synthetic_outrigger_receipt()
    receipt["inspection"]["violations"] = [{"code": "audit", pair_key: pair_value}]
    receipt["inspection"]["clean"] = False
    receipt["verdict"] = "BLOCKED"
    sealed = _reseal_outrigger(receipt)

    parsed = loads_strict_json(json.dumps(sealed, allow_nan=False))
    res = validate_outrigger_receipt(parsed)
    assert res.ok is False
    codes = {e.code for e in res.errors}
    assert expected_code in codes, f"{pair_key}: expected {expected_code}, got {codes}"

    with pytest.raises(CardGenerationError):
        render_summary_card([parsed])


def test_summary_card_rejects_escaped_opsec_leak_in_title_and_tampered_bundle() -> None:
    outrigger = build_synthetic_outrigger_receipt()
    leaked_title = "Card\n/" + "home" + "/alice/report"
    with pytest.raises(CardGenerationError, match="OPSEC gate failed"):
        render_summary_card([outrigger], title=leaked_title)

    # Also verify a tampered HTML card embedding a decoded leak in notes fails verify_summary_card
    clean_html, _ = render_summary_card([outrigger])
    marker = '<script id="boylenet-telemetry-bundle" type="application/json">\n'
    end_marker = "\n  </script>"
    start = clean_html.index(marker) + len(marker)
    end = clean_html.index(end_marker, start)
    bundle = json.loads(clean_html[start:end])
    bundle["receipts"][0]["notes"] = "ok\n" + "Coo" + "kie: session=abcdef1234567890"
    bundle["receipts"][0] = _reseal_outrigger(bundle["receipts"][0])
    resealed_bundle = seal_receipt(bundle, digest_field="bundle_sha256")
    tampered_html = (
        clean_html[:start]
        + json.dumps(resealed_bundle, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False)
        + clean_html[end:]
    )
    rt = verify_summary_card(tampered_html)
    assert rt.ok is False
    assert rt.opsec_findings_count > 0
    assert any(f.code == "cookie_header" for f in rt.opsec_findings)


@pytest.mark.parametrize("bad_metrics", [[], "not-a-dict", None, 42])
def test_ecosystem_receipt_rejects_non_dict_metrics_before_render(
    bad_metrics: Any,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    html_text = TOUR_HTML_PATH.read_text(encoding="utf-8")
    receipts = _extract_js_json_const(html_text, "RECEIPTS")
    bad = copy.deepcopy(receipts["triad"]["data"])
    bad["metrics"] = bad_metrics
    bad = seal_receipt(bad, digest_field="payload_sha256")

    res = validate_ecosystem_receipt(bad)
    assert res.ok is False
    assert any(e.code == "invalid_type" and e.field == "metrics" for e in res.errors)

    with pytest.raises(CardGenerationError, match="invalid_type"):
        render_summary_card([bad])

    bad_path = tmp_path / "bad_eco.json"
    bad_path.write_text(json.dumps(bad, allow_nan=False), encoding="utf-8")
    out_html = tmp_path / "eco.html"
    assert cli_main(["render-card", str(bad_path), "-o", str(out_html), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "FAIL"
    assert not out_html.exists()


def test_outrigger_could_not_look_card_renders_honestly_without_blocked_label() -> None:
    cnl = build_synthetic_outrigger_receipt()
    cnl["inspection"] = None
    cnl["acceptance_paths_changed"] = []
    cnl["sandbox"] = {"mode": "none", "network": "not-run"}
    cnl["tests"] = []
    cnl["verdict"] = "COULD_NOT_LOOK"
    cnl["reason"] = "bwrap unavailable in test host"
    cnl["baseline_local_cpu_s"] = None
    cnl["savings_basis"] = "unmeasured"
    cnl["estimated_local_cpu_s_saved"] = 0.0
    cnl = _reseal_outrigger(cnl)

    html_doc, report = render_summary_card([cnl])
    assert report.ok is True
    assert "COULD_NOT_LOOK" in html_doc
    assert "COULD_NOT_LOOK (no inspection)" in html_doc
    assert "BLOCKED (n/a violations)" not in html_doc
    assert verify_summary_card(html_doc, expected_receipts=[cnl]).ok is True


def test_hostile_json_overflow_non_finite_and_deep_nesting_fail_cleanly(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. 1e400 and -1e400 rejected cleanly by loads_strict_json, validate_receipt_file, and CLI
    for bad_num in ("1e400", "-1e400"):
        raw = f'{{"schema": "{OUTRIGGER_SCHEMA}", "elapsed_s": {bad_num}}}'
        with pytest.raises(StrictJsonError, match="Non-finite"):
            loads_strict_json(raw)

        bad_file = tmp_path / f"overflow_{bad_num.replace('-', 'neg')}.json"
        bad_file.write_text(raw, encoding="utf-8")
        parsed, res = validate_receipt_file(bad_file)
        assert parsed is None
        assert res.ok is False
        assert any(e.code == "strict_json_error" for e in res.errors)

        assert cli_main(["verify", "--json", str(bad_file)]) == 1
        out = json.loads(capsys.readouterr().out)
        assert out["status"] == "FAIL"

    # 2. Extremely large integer (10**400) rejected cleanly without OverflowError
    huge_int_e35 = build_synthetic_e35_receipt()
    huge_int_e35["nvcc_compile_s"] = 10**400
    huge_int_e35 = _reseal_e35(huge_int_e35)
    huge_res = validate_receipt(huge_int_e35)
    assert huge_res.ok is False
    assert any(e.code == "invalid_numeric" and e.field == "nvcc_compile_s" for e in huge_res.errors)

    # 3. Direct in-memory float('inf') returns structured FAIL instead of traceback
    inf_e35 = build_synthetic_e35_receipt()
    inf_e35["nvcc_compile_s"] = float("inf")
    inf_res = validate_receipt(inf_e35)
    assert inf_res.ok is False
    assert any(e.code == "invalid_numeric" for e in inf_res.errors)
    assert any(e.code == "strict_json_error" for e in inf_res.errors)

    # 4. Very deep JSON nesting fails cleanly without RecursionError
    deep_raw = "[" * 5000 + "0" + "]" * 5000
    with pytest.raises(StrictJsonError):
        loads_strict_json(deep_raw)

    deep_file = tmp_path / "deep.json"
    deep_file.write_text(deep_raw, encoding="utf-8")
    parsed_deep, res_deep = validate_receipt_file(deep_file)
    assert parsed_deep is None
    assert res_deep.ok is False
    assert any(e.code == "strict_json_error" for e in res_deep.errors)

    assert cli_main(["verify", "--json", str(deep_file)]) == 1
    deep_out = json.loads(capsys.readouterr().out)
    assert deep_out["status"] == "FAIL"

    # 5. Deeply nested in-memory dict returns structured FAIL without RecursionError
    nested: dict[str, Any] = {"leaf": "ok"}
    for _ in range(1500):
        nested = {"a": nested}
    nested_res = validate_receipt(nested)
    assert nested_res.ok is False
    assert any(e.code == "strict_json_error" for e in nested_res.errors)


def _tamper_card_bundle_receipt(clean_html: str, mutated_receipt: dict[str, Any]) -> str:
    """Replace receipt[0] inside an HTML summary card bundle and reseal bundle_sha256."""
    marker = '<script id="boylenet-telemetry-bundle" type="application/json">\n'
    end_marker = "\n  </script>"
    start = clean_html.index(marker) + len(marker)
    end = clean_html.index(end_marker, start)
    bundle = json.loads(clean_html[start:end])
    bundle["receipts"][0] = mutated_receipt
    resealed = seal_receipt(bundle, digest_field="bundle_sha256")
    embedded = json.dumps(resealed, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False)
    return clean_html[:start] + embedded + clean_html[end:]


@pytest.mark.parametrize(
    ("case_name", "family", "expected_code", "expected_field"),
    [
        (
            "e35_full_m_huge_int",
            "e35",
            "invalid_positive_int",
            "full_layer_results[0].M_draft_tokens",
        ),
        (
            "e35_attn_m_huge_int",
            "e35",
            "invalid_positive_int",
            "attn_only_ablation[0].M_draft_tokens",
        ),
        (
            "e35_eager_ms_subnormal",
            "e35",
            "invalid_numeric",
            "full_layer_results[0].eager_layer_ms",
        ),
        (
            "e35_unified_ms_subnormal",
            "e35",
            "invalid_numeric",
            "full_layer_results[0].unified_layer_ms",
        ),
        (
            "e35_eager_energy_underflow",
            "e35",
            "invalid_numeric",
            "full_layer_results[0].eager_mj_per_tok_32L",
        ),
        (
            "e35_unified_energy_underflow",
            "e35",
            "invalid_numeric",
            "full_layer_results[0].unified_mj_per_tok_32L",
        ),
        (
            "e35_eager_ms_overflow",
            "e35",
            "invalid_numeric",
            "full_layer_results[0].eager_layer_ms",
        ),
        (
            "e35_attn_ratio_overflow",
            "e35",
            "invalid_numeric",
            "attn_only_ablation[0].raw_speedup_x",
        ),
        (
            "e35_meter_list",
            "e35",
            "unknown_meter_source",
            "power_provenance[0].meter_source",
        ),
        (
            "e35_meter_dict",
            "e35",
            "unknown_meter_source",
            "power_provenance[0].meter_source",
        ),
        (
            "eco_meter_list",
            "eco",
            "unknown_meter_source",
            "power_provenance[0].meter_source",
        ),
        (
            "eco_meter_dict",
            "eco",
            "unknown_meter_source",
            "power_provenance[0].meter_source",
        ),
        (
            "outrigger_verdict_list",
            "outrigger",
            "invalid_verdict",
            "verdict",
        ),
        (
            "outrigger_verdict_dict",
            "outrigger",
            "invalid_verdict",
            "verdict",
        ),
        (
            "outrigger_savings_basis_list",
            "outrigger",
            "invalid_savings_basis",
            "savings_basis",
        ),
        (
            "outrigger_savings_basis_dict",
            "outrigger",
            "invalid_savings_basis",
            "savings_basis",
        ),
    ],
)
def test_hostile_json_overflow_underflow_and_unhashable_fail_closed(
    case_name: str,
    family: str,
    expected_code: str,
    expected_field: str,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Huge ints, subnormal/overflow floats, and list/dict enum values return structured FAIL."""
    if family == "e35":
        base = build_synthetic_e35_receipt()
        digest_field = "receipt_sha256"
    elif family == "outrigger":
        base = build_synthetic_outrigger_receipt()
        digest_field = "seal_sha256"
    else:
        html_text = TOUR_HTML_PATH.read_text(encoding="utf-8")
        receipts = _extract_js_json_const(html_text, "RECEIPTS")
        base = copy.deepcopy(receipts["triad"]["data"])
        digest_field = "payload_sha256"

    clean_html, _ = render_summary_card([base])

    mutated = copy.deepcopy(base)
    if case_name == "e35_full_m_huge_int":
        mutated["full_layer_results"][0]["M_draft_tokens"] = 10**400
    elif case_name == "e35_attn_m_huge_int":
        mutated["attn_only_ablation"][0]["M_draft_tokens"] = 10**400
    elif case_name == "e35_eager_ms_subnormal":
        mutated["full_layer_results"][0]["eager_layer_ms"] = 5e-324
    elif case_name == "e35_unified_ms_subnormal":
        mutated["full_layer_results"][0]["unified_layer_ms"] = 5e-324
    elif case_name == "e35_eager_energy_underflow":
        mutated["full_layer_results"][0]["eager_layer_ms"] = 1e-200
        mutated["full_layer_results"][0]["eager_avg_w"] = 1e-200
    elif case_name == "e35_unified_energy_underflow":
        mutated["full_layer_results"][0]["unified_layer_ms"] = 1e-200
        mutated["full_layer_results"][0]["unified_avg_w"] = 1e-200
    elif case_name == "e35_eager_ms_overflow":
        mutated["full_layer_results"][0]["eager_layer_ms"] = 1e308
    elif case_name == "e35_attn_ratio_overflow":
        mutated["attn_only_ablation"][0]["sdpa_fp16_ms"] = 1e308
        mutated["attn_only_ablation"][0]["ours_int8kv_ms"] = 1e-308
    elif case_name in {"e35_meter_list", "eco_meter_list"}:
        mutated["power_provenance"][0]["meter_source"] = []
    elif case_name in {"e35_meter_dict", "eco_meter_dict"}:
        mutated["power_provenance"][0]["meter_source"] = {}
    elif case_name == "outrigger_verdict_list":
        mutated["verdict"] = []
    elif case_name == "outrigger_verdict_dict":
        mutated["verdict"] = {}
    elif case_name == "outrigger_savings_basis_list":
        mutated["savings_basis"] = []
    elif case_name == "outrigger_savings_basis_dict":
        mutated["savings_basis"] = {}
    else:
        raise AssertionError(f"unexpected case_name: {case_name}")

    sealed = seal_receipt(mutated, digest_field=digest_field)

    # 1. Direct validate_receipt returns structured FAIL without raising
    res = validate_receipt(sealed)
    assert res.ok is False, f"{case_name}: expected FAIL"
    assert any(e.code == expected_code and e.field == expected_field for e in res.errors), (
        f"{case_name}: expected ({expected_code}, {expected_field}), got {res.errors}"
    )

    # 2. Tampered HTML summary card bundle fails cleanly in verify_summary_card
    tampered_html = _tamper_card_bundle_receipt(clean_html, sealed)
    card_report = verify_summary_card(tampered_html)
    assert card_report.ok is False, f"{case_name}: expected card verification FAIL"
    assert len(card_report.receipt_results) == 1
    assert any(
        e.code == expected_code and e.field == expected_field
        for e in card_report.receipt_results[0].errors
    ), f"{case_name}: card missing ({expected_code}, {expected_field})"

    # 3. CLI verify --json exits 1 with valid JSON FAIL payload
    bad_json = tmp_path / f"{case_name}.json"
    bad_json.write_text(json.dumps(sealed, allow_nan=False), encoding="utf-8")
    assert cli_main(["verify", "--json", str(bad_json)]) == 1
    verify_out = json.loads(capsys.readouterr().out)
    assert verify_out["status"] == "FAIL"
    assert verify_out["results"][0]["ok"] is False
    assert any(
        e["code"] == expected_code and e["field"] == expected_field
        for e in verify_out["results"][0]["errors"]
    )

    # 4. CLI verify-card --json exits 1 with valid JSON FAIL payload
    bad_card = tmp_path / f"{case_name}.html"
    bad_card.write_text(tampered_html, encoding="utf-8")
    assert cli_main(["verify-card", "--json", str(bad_card)]) == 1
    card_out = json.loads(capsys.readouterr().out)
    assert card_out["status"] == "FAIL"
    assert card_out["verification"]["ok"] is False
    assert any(
        e["code"] == expected_code and e["field"] == expected_field
        for e in card_out["verification"]["receipt_results"][0]["errors"]
    )


@pytest.mark.parametrize(
    ("table_key", "baseline_key", "candidate_key", "baseline_val", "expected_field"),
    [
        (
            "attn_only_ablation",
            "sdpa_sm_mhz",
            "ours_sm_mhz",
            1e-308,
            "attn_only_ablation[0].clock_delta_pct",
        ),
        (
            "attn_only_ablation",
            "sdpa_sm_mhz",
            "ours_sm_mhz",
            1e-305,
            "attn_only_ablation[0].clock_delta_pct",
        ),
        (
            "full_layer_results",
            "eager_sm_mhz_avg",
            "unified_sm_mhz_avg",
            1e-308,
            "full_layer_results[0].clock_delta_pct",
        ),
    ],
)
def test_e35_clock_delta_overflow_fails_closed_with_strict_json(
    table_key: str,
    baseline_key: str,
    candidate_key: str,
    baseline_val: float,
    expected_field: str,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Subnormal/tiny SM clocks overflowing clock_delta_pct return FAIL and strict JSON."""
    receipt = build_synthetic_e35_receipt()
    row = receipt[table_key][0]
    row[baseline_key] = baseline_val
    row["clock_adj_speedup_x"] = row["raw_speedup_x"] * (baseline_val / row[candidate_key])
    if table_key == "full_layer_results":
        row["clock_conservative"] = False
    sealed = _reseal_e35(receipt)

    res = validate_receipt(sealed)
    assert res.ok is False
    assert any(e.code == "non_finite_metric" and e.field == expected_field for e in res.errors), (
        res.errors
    )

    strict_payload = json.dumps(res.to_dict(), allow_nan=False)
    assert "Infinity" not in strict_payload
    assert "NaN" not in strict_payload

    summary_rows = (
        res.summary["attn_rows"]
        if table_key == "attn_only_ablation"
        else res.summary["full_layer_rows"]
    )
    assert summary_rows[0]["clock_delta_pct"] is None

    bad_json = tmp_path / f"clk_overflow_{table_key}_{baseline_val}.json"
    bad_json.write_text(json.dumps(sealed, allow_nan=False), encoding="utf-8")
    assert cli_main(["verify", "--json", str(bad_json)]) == 1
    cli_stdout = capsys.readouterr().out
    parsed_cli = loads_strict_json(cli_stdout)
    assert parsed_cli["status"] == "FAIL"
    assert parsed_cli["results"][0]["ok"] is False
    assert any(
        e["code"] == "non_finite_metric" and e["field"] == expected_field
        for e in parsed_cli["results"][0]["errors"]
    )

    # Also verify HTML summary card bundle rejects the same receipt cleanly
    clean_html, _ = render_summary_card([build_synthetic_e35_receipt()])
    tampered_html = _tamper_card_bundle_receipt(clean_html, sealed)
    bad_card = tmp_path / f"clk_overflow_{table_key}_{baseline_val}.html"
    bad_card.write_text(tampered_html, encoding="utf-8")
    assert cli_main(["verify-card", "--json", str(bad_card)]) == 1
    card_cli = loads_strict_json(capsys.readouterr().out)
    assert card_cli["status"] == "FAIL"
    assert card_cli["verification"]["ok"] is False
    assert any(
        e["code"] == "non_finite_metric" and e["field"] == expected_field
        for e in card_cli["verification"]["receipt_results"][0]["errors"]
    )


def test_rfc8785_unicode_preservation_escapes_key_order_and_surrogate_rejection() -> None:
    """RFC 8785 §3.2.2.2 string serialization and §3.2.3 UTF-16 code-unit key ordering."""
    import hashlib

    # 1. Exact Outrigger interoperability case: literal '°' in sealed notes
    outrigger = build_synthetic_outrigger_receipt()
    del outrigger["seal_sha256"]
    outrigger["notes"] = "25 °C"
    canon_out = canonical_rfc8785_json(outrigger)
    assert '"25 °C"' in canon_out
    assert r"\u00b0" not in canon_out
    outrigger["seal_sha256"] = hashlib.sha256(canon_out.encode("utf-8")).hexdigest()
    res_out = validate_receipt(outrigger)
    assert res_out.ok is True
    assert res_out.errors == ()

    # 2. Same check for E35 receipt with multiple non-ASCII symbols and astral emoji
    e35 = build_synthetic_e35_receipt()
    del e35["receipt_sha256"]
    e35["notes"] = "25 °C × 2 ≤ 50 °C 😀"
    canon_e35 = canonical_rfc8785_json(e35)
    assert '"25 °C × 2 ≤ 50 °C 😀"' in canon_e35
    e35["receipt_sha256"] = hashlib.sha256(canon_e35.encode("utf-8")).hexdigest()
    res_e35 = validate_receipt(e35)
    assert res_e35.ok is True
    assert res_e35.errors == ()

    # Round-trip through offline HTML card generator preserves exact Unicode receipt
    html_doc, card_report = render_summary_card([e35, outrigger])
    assert card_report.ok is True
    assert verify_summary_card(html_doc, expected_receipts=[e35, outrigger]).ok is True

    # 3. Control characters U+0000..U+001F, quote, backslash, and slash per RFC 8785 §3.2.2.2
    ctrl_input = "".join(chr(cp) for cp in range(0x20)) + '"\\/'
    expected_ctrl = (
        '"'
        + "".join(
            {
                0x08: r"\b",
                0x09: r"\t",
                0x0A: r"\n",
                0x0C: r"\f",
                0x0D: r"\r",
            }.get(cp, f"\\u{cp:04x}")
            for cp in range(0x20)
        )
        + r"\"\\/"
        + '"'
    )
    assert canonical_rfc8785_json(ctrl_input) == expected_ctrl

    # Printable non-ASCII, BMP, DEL, line separators, and astral planes remain unescaped
    sample = "25 °C × ≤ € 東京 \x7f \u2028 \u2029 😀 𝄞"
    assert canonical_rfc8785_json(sample) == f'"{sample}"'

    # 4. UTF-16 code unit key order per RFC 8785 §3.2.3 (U+1F600 precedes U+E000 and U+FB33)
    obj = {
        "\ufb33": 1,
        "\ue000": 2,
        "\U0001f600": 3,
        "\u20ac": 4,
        "\u00f6": 5,
        "\u0080": 6,
        "1": 7,
        "\r": 8,
    }
    canon_obj = canonical_rfc8785_json(obj)
    expected_order = ["\r", "1", "\u0080", "\u00f6", "\u20ac", "\U0001f600", "\ue000", "\ufb33"]
    assert list(json.loads(canon_obj).keys()) == expected_order

    # 5. Lone surrogates (U+D800..U+DFFF) rejected in values, keys, and validate_receipt
    for bad_str in ("\ud800", "\udfff", "\ud83d\ude00"):
        with pytest.raises(StrictJsonError, match="surrogate"):
            canonical_rfc8785_json(bad_str)
        with pytest.raises(StrictJsonError, match="surrogate"):
            canonical_rfc8785_json({bad_str: 1})

    bad_surrogate_rec = build_synthetic_outrigger_receipt()
    bad_surrogate_rec["notes"] = "bad \ud800 surrogate"
    surr_res = validate_receipt(bad_surrogate_rec)
    assert surr_res.ok is False
    assert any(e.code == "strict_json_error" for e in surr_res.errors)
    assert json.dumps(surr_res.to_dict(), allow_nan=False)


def test_rfc8785_numeric_serialization_appendix_b_and_astra_repro() -> None:
    """RFC 8785 §3.2.2.3 / Appendix B ECMAScript Number::toString float serialization."""
    import hashlib
    import struct

    # 1. Exact Astra R5 repro: elapsed_s = 1e-6 must serialize as 0.000001 (not 1e-06)
    outrigger = build_synthetic_outrigger_receipt()
    outrigger.pop("seal_sha256")
    outrigger["elapsed_s"] = 1e-6
    canonical_body = canonical_rfc8785_json(outrigger)
    assert '"elapsed_s":0.000001' in canonical_body
    assert "1e-06" not in canonical_body
    canonical_seal = hashlib.sha256(canonical_body.encode("utf-8")).hexdigest()
    res_canon = validate_receipt({**outrigger, "seal_sha256": canonical_seal})
    assert res_canon.ok is True
    assert res_canon.errors == ()

    # Combined RFC 8785 Unicode + 1e-6 float: Python's 1e-06 body must be rejected
    outrigger_uni = dict(outrigger)
    outrigger_uni["notes"] = "25 °C"
    uni_body = canonical_rfc8785_json(outrigger_uni)
    assert '"elapsed_s":0.000001' in uni_body
    assert '"notes":"25 °C"' in uni_body
    uni_ok = validate_receipt(
        {**outrigger_uni, "seal_sha256": hashlib.sha256(uni_body.encode("utf-8")).hexdigest()}
    )
    assert uni_ok.ok is True
    bad_py_body = uni_body.replace("0.000001", "1e-06")
    uni_bad = validate_receipt(
        {**outrigger_uni, "seal_sha256": hashlib.sha256(bad_py_body.encode("utf-8")).hexdigest()}
    )
    assert uni_bad.ok is False
    assert any(e.code == "seal_mismatch" for e in uni_bad.errors)

    # 2. Boundary and RFC 8785 Appendix B IEEE-754 vectors (verified against Node.js)
    appendix_b_vectors: list[tuple[float, str]] = [
        (0.0, "0"),
        (-0.0, "0"),
        (1.0, "1"),
        (-1.0, "-1"),
        (100.0, "100"),
        (4.50, "4.5"),
        (0.1, "0.1"),
        (2e-3, "0.002"),
        (1e-4, "0.0001"),
        (1e-5, "0.00001"),
        (1e-6, "0.000001"),
        (-0.000001, "-0.000001"),
        (1.23e-6, "0.00000123"),
        (1e-7, "1e-7"),
        (-1e-7, "-1e-7"),
        (1.23e-7, "1.23e-7"),
        (1e-27, "1e-27"),
        (1e20, "100000000000000000000"),
        (-1e20, "-100000000000000000000"),
        (9.999999999999999e20, "999999999999999900000"),
        (1e20 + 16384.0, "100000000000000020000"),
        (1e21, "1e+21"),
        (-1e21, "-1e+21"),
        (1.23e21, "1.23e+21"),
        (1e23, "1e+23"),
        (1e25, "1e+25"),
        (1e30, "1e+30"),
        (333333333.33333329, "333333333.3333333"),
        (5e-324, "5e-324"),
        (-5e-324, "-5e-324"),
        (2.2250738585072014e-308, "2.2250738585072014e-308"),
        (1.7976931348623157e308, "1.7976931348623157e+308"),
        (-1.7976931348623157e308, "-1.7976931348623157e+308"),
        (float(2**53), "9007199254740992"),
        (float(2**53 + 2), "9007199254740994"),
        (float(2**60), "1152921504606847000"),
        (struct.unpack(">d", bytes.fromhex("3eb0c6f7a0b5ed8c"))[0], "9.999999999999997e-7"),
        (struct.unpack(">d", bytes.fromhex("3eb0c6f7a0b5ed8d"))[0], "0.000001"),
        (struct.unpack(">d", bytes.fromhex("3c91a2b3c4d5e6f7"))[0], "6.118562446823084e-17"),
        (struct.unpack(">d", bytes.fromhex("3a83126e978d4fdf"))[0], "7.70311945440007e-27"),
        (struct.unpack(">d", bytes.fromhex("444b1ae4d6e2ef4f"))[0], "999999999999999900000"),
        (struct.unpack(">d", bytes.fromhex("444b1ae4d6e2ef50"))[0], "1e+21"),
    ]
    for value, expected in appendix_b_vectors:
        assert canonical_rfc8785_json(value) == expected, f"{value!r}: expected {expected!r}"

    # 3. Primitives: bool checked before int, None -> null, exact decimal ints
    assert canonical_rfc8785_json([True, False, None, 0, 1, -42, 10**22]) == (
        "[true,false,null,0,1,-42,10000000000000000000000]"
    )

    # 4. Non-finite floats must raise StrictJsonError
    for bad_float in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(StrictJsonError, match="Non-finite"):
            canonical_rfc8785_json(bad_float)

    # 5. Ecosystem receipt (allow_compact_compat=False) rejects 1e-06 seal and accepts 0.000001
    html_text = TOUR_HTML_PATH.read_text(encoding="utf-8")
    receipts = _extract_js_json_const(html_text, "RECEIPTS")
    eco = copy.deepcopy(receipts["triad"]["data"])
    eco.pop("payload_sha256")
    eco["metrics"] = dict(eco["metrics"], tiny_s=1e-6, huge_s=1e21)
    eco_body = canonical_rfc8785_json(eco)
    assert '"huge_s":1e+21' in eco_body
    assert '"tiny_s":0.000001' in eco_body
    eco_ok = validate_ecosystem_receipt(
        {**eco, "payload_sha256": hashlib.sha256(eco_body.encode("utf-8")).hexdigest()}
    )
    assert eco_ok.ok is True
    eco_py_body = eco_body.replace("0.000001", "1e-06")
    eco_bad = validate_ecosystem_receipt(
        {**eco, "payload_sha256": hashlib.sha256(eco_py_body.encode("utf-8")).hexdigest()}
    )
    assert eco_bad.ok is False
    assert any(e.code == "digest_mismatch" for e in eco_bad.errors)
