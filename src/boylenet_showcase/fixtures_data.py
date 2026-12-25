"""Sanitized synthetic fixture builders for offline E35 and Outrigger round-trip demos.

All bundled fixtures are explicitly marked ``synthetic: true`` with complete
scientific-honesty caveats and zero private hostnames, IPs, emails, serials, or
user paths.
"""

from __future__ import annotations

from typing import Any

from .canonical import seal_receipt
from .validator import E35_SCHEMA_VERSION, OUTRIGGER_SCHEMA


def build_synthetic_e35_receipt() -> dict[str, Any]:
    """Build a canonical, OPSEC-clean synthetic Turing SM75 E35 receipt fixture.

    Includes both clock-conservative rows, one boost-inflated row (M=4) where
    raw vs clock-adjusted speedup diverges, and one high-batch regression row
    (M=16, < 1.0x) to prove explicit caveat and honest regression enforcement.
    """
    attn_specs: list[tuple[int, str, float, float, float, float, float]] = [
        (1, "E17_SPLITK_SIMT_M1", 1.8200, 0.3400, 1110.0, 1110.0, 198.40),
        (2, "E35_CUDA_0X6400_INT8_WMMA_2XOCC", 1.9400, 0.6200, 1125.0, 1125.0, 108.60),
        (4, "E35_CUDA_0X6400_INT8_WMMA_2XOCC", 2.1800, 1.0900, 1080.0, 1215.0, 61.90),
        (8, "E35_CUDA_0X6400_INT8_WMMA_2XOCC", 2.6400, 2.3800, 1095.0, 1095.0, 56.70),
        (16, "E35_CUDA_0X6400_INT8_WMMA_2XOCC", 3.4200, 3.8500, 1065.0, 1065.0, 70.10),
    ]
    attn_rows: list[dict[str, Any]] = []
    for m_val, kernel, s_ms, o_ms, s_clk, o_clk, bw in attn_specs:
        raw_x = s_ms / o_ms
        clk_x = raw_x * (s_clk / o_clk)
        attn_rows.append(
            {
                "M_draft_tokens": m_val,
                "attn_kernel": kernel,
                "sdpa_fp16_ms": round(s_ms, 4),
                "ours_int8kv_ms": round(o_ms, 4),
                "raw_speedup_x": round(raw_x, 4),
                "clock_adj_speedup_x": round(clk_x, 4),
                "sdpa_sm_mhz": round(s_clk, 1),
                "ours_sm_mhz": round(o_clk, 1),
                "eff_kv_bw_gb_s": round(bw, 2),
            }
        )

    full_specs: list[tuple[int, str, str, float, float, float, float, float, float]] = [
        (1, "E28_LDG128_SIMT", "E17_SPLITK_SIMT_M1", 4.6200, 1.1550, 62.4, 58.2, 1110.0, 1110.0),
        (
            2,
            "E29_WMMA_TC_SK2",
            "E35_CUDA_0X6400_INT8_WMMA_2XOCC",
            4.9400,
            1.8500,
            64.1,
            61.0,
            1110.0,
            1110.0,
        ),
        (
            4,
            "E29_WMMA_TC_SK2",
            "E35_CUDA_0X6400_INT8_WMMA_2XOCC",
            5.4600,
            2.7300,
            65.5,
            66.8,
            1065.0,
            1185.0,
        ),
        (
            8,
            "E29_WMMA_TC_SK2",
            "E35_CUDA_0X6400_INT8_WMMA_2XOCC",
            6.3200,
            4.4800,
            67.2,
            68.0,
            1080.0,
            1080.0,
        ),
        (
            16,
            "E29_WMMA_TC_SK2",
            "E35_CUDA_0X6400_INT8_WMMA_2XOCC",
            7.8000,
            8.2000,
            68.5,
            69.1,
            1050.0,
            1050.0,
        ),
    ]
    full_rows: list[dict[str, Any]] = []
    for m_val, lin_k, attn_k, e_ms, u_ms, e_w, u_w, e_clk, u_clk in full_specs:
        raw_x = e_ms / u_ms
        clk_x = raw_x * (e_clk / u_clk)
        e_tok = m_val / (32.0 * e_ms / 1000.0)
        u_tok = m_val / (32.0 * u_ms / 1000.0)
        e_mj = (e_w * 32.0 * e_ms) / m_val
        u_mj = (u_w * 32.0 * u_ms) / m_val
        delta_pct = ((u_mj - e_mj) / e_mj) * 100.0
        full_rows.append(
            {
                "M_draft_tokens": m_val,
                "active_linear_kernel": lin_k,
                "active_attn_kernel": attn_k,
                "seq_len": 32768,
                "eager_layer_ms": round(e_ms, 4),
                "unified_layer_ms": round(u_ms, 4),
                "raw_speedup_x": round(raw_x, 4),
                "clock_adj_speedup_x": round(clk_x, 4),
                "eager_32L_tok_s": round(e_tok, 2),
                "unified_32L_tok_s": round(u_tok, 2),
                "eager_avg_w": round(e_w, 2),
                "unified_avg_w": round(u_w, 2),
                "eager_mj_per_tok_32L": round(e_mj, 2),
                "unified_mj_per_tok_32L": round(u_mj, 2),
                "energy_delta_pct": round(delta_pct, 2),
                "eager_sm_mhz_avg": round(e_clk, 1),
                "unified_sm_mhz_avg": round(u_clk, 1),
                "clock_conservative": u_clk <= e_clk + 5.0,
            }
        )

    raw_receipt: dict[str, Any] = {
        "schema_version": E35_SCHEMA_VERSION,
        "experiment_id": "silicon-e35-sm75-32k-synthetic-fixture",
        "executed_utc": "2026-12-25T12:00:00Z",
        "nvcc_compile_s": 14.25,
        "positive_controls": {
            "cuda_mshared_attn_m2_cos": 0.999412,
            "cuda_mshared_attn_m2_max_abs_err": 0.00418,
            "cuda_mshared_attn_m16_cos": 0.999284,
            "cuda_mshared_attn_m16_max_abs_err": 0.00492,
        },
        "hardware": {
            "gpu_name": "NVIDIA Tesla T4 (Synthetic Reference)",
            "compute_capability": [7, 5],
            "torch_version": "2.6.0+cu124",
            "triton_version": "3.2.0",
            "cuda_version": "12.4",
        },
        "model_config": {
            "arch": "Llama-3-8B-layer-32K-ctx",
            "d_model": 4096,
            "h_q": 32,
            "h_kv": 8,
            "head_dim": 128,
            "d_ff": 14336,
            "seq_len": 32768,
        },
        "simulation_only": True,
        "synthetic": True,
        "fleet_watt_credit_w": 0.0,
        "power_provenance": [
            {
                "meter_source": "nvml_board",
                "provenance_class": "silicon",
                "includes_wall_overhead": False,
                "power_w": 64.0,
                "energy_j": None,
                "duration_s": None,
            }
        ],
        "caveats": [
            (
                "Synthetic fixture (synthetic=true, simulation_only=true) for offline schema "
                "and card verification; not measured silicon telemetry."
            ),
            (
                "SM boost clock divergence at M=4 (+120 MHz unified vs eager) inflates raw "
                "speedup; clock-adjusted speedup is the conservative primary metric."
            ),
            (
                "NVML board wattage reports silicon board power only "
                "(includes_wall_overhead=false) and excludes AC/PSU wall losses."
            ),
            (
                "32L throughput and mJ/tok figures are single-layer projections extrapolated "
                "to 32 transformer layers."
            ),
            (
                "M=16 exhibits a clock-adjusted slowdown (< 1.0x regression) relative to "
                "eager FP16 baseline and is retained without omission."
            ),
        ],
        "attn_only_ablation": attn_rows,
        "full_layer_results": full_rows,
        "notes": (
            "Sanitized synthetic SM75 E35 fixture exercising raw-vs-clock-adjusted "
            "verification and caveat enforcement."
        ),
    }
    return seal_receipt(raw_receipt, digest_field="receipt_sha256")


def build_synthetic_outrigger_receipt() -> dict[str, Any]:
    """Build a canonical, OPSEC-clean synthetic Outrigger fork-and-validate receipt."""
    raw_receipt: dict[str, Any] = {
        "schema": OUTRIGGER_SCHEMA,
        "created_at": "2026-12-25T12:05:00Z",
        "task_id": "outrigger-roundtrip-demo-01",
        "repo": "Boylenet-Labs/showcase-kit",
        "source": "local-mirror:Boylenet-Labs/showcase-kit",
        "fork_ref": "refs/heads/feat/outrigger-roundtrip-demo",
        "pinned_base_sha": "ba96ecf3713d5c490a5a11a577835d17eb18c006",
        "candidate_sha": "39b1c6c4a0d5424e763487019f0f99b8b27999d1",
        "lease_epoch": 1,
        "acceptance_tests_sha256": (
            "d40da1a919bdfdbafdc88c3e0f56fb6c2638008256c81a5c694c707b5c75c3c9"
        ),
        "inspection": {
            "base_sha": "ba96ecf3713d5c490a5a11a577835d17eb18c006",
            "candidate_sha": "39b1c6c4a0d5424e763487019f0f99b8b27999d1",
            "tree_sha256": "75da7f4a54d17fef9d5f7e4c86e096c80c35a823",
            "diff_sha256": "17643f451021111eeb9c9cea13da099157c5ecd5e424bbca8dcab778716ba90f",
            "tree_content_sha256": (
                "ae292f4c636bee2544330129609b12810c791b6488f48784c25675a5180b25e2"
            ),
            "changed_paths": [
                "src/boylenet_showcase/validator.py",
                "src/boylenet_showcase/card_generator.py",
                "tests/test_receipt_validator_and_cards.py",
            ],
            "violations": [],
            "clean": True,
        },
        "acceptance_paths_changed": [
            "tests/test_receipt_validator_and_cards.py",
        ],
        "sandbox": {
            "mode": "bwrap",
            "network": "unshare-net",
        },
        "env_keys": [
            "HOME",
            "LC_ALL",
            "PATH",
            "PYTHONDONTWRITEBYTECODE",
            "TMPDIR",
        ],
        "tests": [
            {
                "argv": [
                    "python3",
                    "-B",
                    "-m",
                    "pytest",
                    "-p",
                    "no:cacheprovider",
                    "-q",
                ],
                "exit_code": 0,
                "elapsed_s": 0.94,
                "passed": 108,
                "failed": 0,
                "summary": "108 passed in isolated unshare-net bwrap sandbox",
            },
            {
                "argv": [
                    "python3",
                    "-B",
                    "scripts/verify_opsec_gate.py",
                    "--strict",
                    ".",
                ],
                "exit_code": 0,
                "elapsed_s": 0.12,
                "summary": "OPSEC_GATE PASS: 0 findings",
            },
        ],
        "verdict": "PASS",
        "reason": "diff inspection clean and all isolated acceptance checks exited 0",
        "elapsed_s": 1.42,
        "validator_cpu_s": 1.18,
        "baseline_local_cpu_s": 18.5,
        "savings_basis": "caller-estimate",
        "estimated_local_cpu_s_saved": 17.32,
        "external_references": 0,
        "synthetic": True,
        "caveats": [
            (
                "Synthetic Outrigger fork-and-validate round-trip fixture (synthetic=true) "
                "for offline card verification."
            ),
            (
                "CPU savings estimate uses caller-estimate basis and is not a measured "
                "wall-energy reduction."
            ),
        ],
        "notes": (
            "Sanitized synthetic Outrigger receipt asserting zero external references "
            "and clean bwrap unshare-net isolation."
        ),
    }
    return seal_receipt(raw_receipt, digest_field="seal_sha256")
