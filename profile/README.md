# Boylenet Labs

**Reproducible systems engineering for heterogeneous compute, power-aware scheduling, and honest measurement.**

*How much useful, verifiable computation can we extract from hardware people already own?*

![Boylenet-Labs Ecosystem Architecture](../assets/boylenet_ecosystem_architecture.svg)

> **Public Release Note:** Every live repository listed below is an independent public repository under `Boylenet-Labs/<repo>` that runs standalone with zero mandatory sibling installs. Planned ecosystem modules (`boylenet-ecosystem` and `observatory`) are explicitly marked as forthcoming and are not yet live GitHub repositories. Use the offline interactive walkthrough at [`walkthrough/ecosystem_interactive_tour.html`](../walkthrough/ecosystem_interactive_tour.html) to inspect standalone vs. integrated modes, schemas, and sanitized receipts without network access.

---

## Architectural Principles

1. **Standalone-First, Optionally Composable** — Every tool installs, tests, and executes independently with zero mandatory sibling repositories and zero circular dependencies. Cross-project integration happens strictly through optional capability discovery (`importlib.metadata` entry points in group `boylenet.ecosystem.v1` or local JSON manifest directories). Missing peers resolve cleanly to `COULD_NOT_LOOK` without crashing or inventing data.
2. **Simulation-Only Safety Boundaries** — Control-plane and electrical-graph tooling (`Boylenet-Labs/grid`, package `boylenet-grid`) enforces `execution_mode = "simulation_only"` at schema validation time. Any request for `network_egress`, `live_hardware_mutation`, `subprocess_execution`, live broker integration, or enforced relay hooks fails closed before execution.
3. **Reproducible, Strict Receipts** — Measurements and audit artifacts serialize as strict RFC 8259 JSON (rejecting duplicate keys, `NaN`, `Infinity`, and excess nesting) with canonical SHA-256 digests compatible with RFC 8785 float normalization. Current `v1` and legacy `v0` formats remain distinguishable via explicit `legacy_adapted` markers.
4. **Zero-Mock Telemetry & Explicit Provenance** — Silicon counters (`rapl_pkg`, `rapl_psys`, `nvml_board`) always carry `includes_wall_overhead: false`; wall meters (`wall_ups`, `pdu_outlet`, `redfish_psu`, `external_wall_meter`) carry `includes_wall_overhead: true`. Contract validators fail closed on mismatches, stale timestamps, thermal throttling masked as `ok`, or IEC binary (`MiB / 1024`) vs. decimal slips.
5. **Fail-Closed OPSEC by Construction** — Sanitization gates run both before emission and on verification: zero RFC 1918 / RFC 6598 / loopback / link-local addresses, zero user home paths, zero MACs or serial/service tags, zero secrets, and zero live telemetry exposure in public artifacts.

---

## Project Portfolio

### Core Infrastructure & Verification Tools (Live Public Repositories)

| Repository | Package | Role | License | Scope & Key Guarantees |
| --- | --- | --- | --- | --- |
| `Boylenet-Labs/atlas` | `boylenet-atlas` | Topology & capability manifests | Apache-2.0 | Read-only hardware probing (`cpu_numa`, `accelerators`, `fabric_links`), `atlas.v1` validation, 5-tier SHA-256 fingerprinting (`hardware_fp`, `firmware_fp`, `software_fp`, `topology_fp`, `roofline_fp` + `cluster_topology_fp`), `atlas diff` drift detection, NFD/DRA preview export, and mandatory OPSEC sanitization. |
| `Boylenet-Labs/grid` | `boylenet-grid` | Power-aware admission simulator | Apache-2.0 | Strictly `simulation_only` electrical-graph DAG solver (`grid_policy.schema.json`, `schema_version: "1.0.0"`). Models NEC 80% continuous branch limits (`1,440 W` / `1,920 W` / `2,880 W` at `120 V` single-phase), provenance safety multipliers (`1.00x` wall UPS to `1.30x` RAPL package), freshness/stale-storm/frozen-gauge guards, `ALLOW`/`DEFER`/`DENY` admission, and `P0`-protected deterministic shedding. |
| `Boylenet-Labs/bench` | `boylenet-bench` | Reproducibility & stats verifier | Apache-2.0 | Zero-dependency Python 3.12+ library and CLI (`boylenet-bench/v1`). Strict receipt validation, IEC binary unit checks, paired Wilcoxon signed-rank / Mann-Whitney U, seeded bootstrap 95% CIs, Holm-Bonferroni `p_holm`, 4-state operating-region verdicts, README-vs-receipt drift checks, Replay v0.1, 13-class OPSEC gate, leaf adapters, and BMF export. |

### Empirical Systems Research Suites (Live Public Repositories)

| Repository | Domain | License | Scope & Verified Artifacts |
| --- | --- | --- | --- |
| `Boylenet-Labs/triad` | Single-package heterogeneous concurrency | Apache-2.0 | Intel Core Ultra 5 235T (`35 W` TDP class) concurrent CPU + integrated Arc Vulkan GPU + NPU 3720 study: `3 x 32.0 s` NTP-aligned 3-node counterbalanced runs, on-package RAPL (`pkg`/`psys`, explicitly non-wall), and two reproduced OpenVINO numerical correctness findings (FP32 `cos_min >= 0.999996` vs. QDQ INT8 `cos_vs_cpu_fp32_pooled = 0.987687`). |
| `Boylenet-Labs/turing` | Legacy GPU (`sm_75`) acceleration | Apache-2.0 | Turing `sm_75` ceiling and kernel study across 52 strict JSON receipts + 1 PCIe offload text receipt (53 total, 9 charts): FlashAttention-Turing attribution, 72-shape `ExLlamaV3` `hgemm_f16acc` crossover, Humming precision ladder, static SageAttention `NO-GO` roofline, 4-engine serving matrix, and codec trade-offs. |
| `Boylenet-Labs/fabric` | Disaggregated KV-cache serving | Apache-2.0 | Dual Tesla T4 codec A/B and operating-region study (`fabric.dual_t4_gpu_codec_ab.v1`): locked pre-registered primary hypothesis family (`m = 4`, cap `<= 8`, power-cliff guard), `256 MiB` wire cap, and `15 + 15 min` `1 Hz` sustained-load replay template. *V2.1 article bundle stays fail-closed until merged receipts populate all placeholders.* |
| `Boylenet-Labs/multipath` | Debug-port & MPTCP networking | `GPL-2.0-only` | Companion to `Boylenet-Labs/usbc-net`: in-kernel USB-C `xhci_dbc` networking reaching `4.4 Gbps` bidirectional, heterogeneous MPTCP reaching `4.322 Gbps` combined, and the preserved immutable `0.002 Gbps` BLEST stall negative control receipt (`boylenet.multipath.physical_active_active.v1`). |
| `Boylenet-Labs/usbc-net` | Direct host-to-host USB-C networking | `GPL-2.0-only` (microbench `MIT`) | In-kernel Linux `xhci_dbc` debug-port networking driver, XDP/socket tooling, CRC32C microbenchmarks, and 24-hour soak harnesses. |

### Publications, Security & Organization (Live Public Repositories)

| Repository | Role | License | Scope |
| --- | --- | --- | --- |
| `Boylenet-Labs/publications` | Research archive & receipts | Apache-2.0 | Reproducible systems research articles, immutable benchmark receipts, and verification suites. |
| `Boylenet-Labs/security-showcase` | Security controls & kernel RCA | MIT | Curated security controls, CI supply-chain provenance gates, and Linux kernel `xhci_dbc` transfer-ring root-cause analysis. |
| `Boylenet-Labs/Boylenet-Labs.github.io` | Benchmark explorer & site | Apache-2.0 | Static GitHub Pages site and interactive benchmark explorer for Boylenet Labs research. |
| `Boylenet-Labs/.github` | Organization profile & methodology | Apache-2.0 | Organization landing profile, contribution guidelines, security policy, and showcase kit. |

### Forthcoming / Planned Ecosystem Modules (Not Live Today)

> **Status:** The two modules below are planned ecosystem components that are **not yet published as live repositories** under `Boylenet-Labs/`. Every live repository above runs standalone without them.

| Planned Module | Status | Planned License | Planned Role & Key Guarantees |
| --- | --- | --- | --- |
| `boylenet-ecosystem` | Forthcoming / planned | MIT | Pure-stdlib Python 3.11+ contract & discovery layer bundling Draft 2020-12 schemas (`boylenet.ecosystem.capability.v1`, `boylenet.ecosystem.receipt.v1`), strict RFC 8259 JSON + RFC 8785 digesting, `simulation_only` safety enforcement, `v0`/`v1` adaptation, and optional `boylenet.ecosystem.v1` discovery. |
| `observatory` | Forthcoming / planned | Apache-2.0 | Offline, fail-closed delayed aggregate snapshot publisher (`boylenet.observatory.public_snapshot.v1`). Strict 14-field allowlist (`additionalProperties: false`), `>= 60 s` UTC bucket delay buffer (`max_depth=1442`), coarse bucketing (`5%` power, `250 W` envelope, `0.1 Gbps` fabric), explicit `SIMULATED` vs. `DELAYED_AGGREGATE` mode, entropy/base64 OPSEC screening, and fail-closed consumer verifier. |

---

## Quickstart Matrix

Every live repository runs locally in read-only, offline, or simulation-only mode with no external cluster required.

| Repository / Module | Install / Check Setup | Primary Check / Demo Command (from repo root) | Default Safety Posture |
| --- | --- | --- | --- |
| `Boylenet-Labs/atlas` (`boylenet-atlas`) | `python3 -m pip install -e ".[dev]"` | `atlas probe --local --sanitize --out local_node.json` | Read-only local inspection, fail-closed OPSEC sanitizer |
| `Boylenet-Labs/grid` (`boylenet-grid`) | `python3 -m pip install -e .` | `grid admit --policy examples/policy_dual_circuit.json --telemetry examples/telemetry_normal.json --job examples/job_rust_compile.json --now-epoch 1766260800.0` | Strictly `simulation_only`, exit `0`/`75`/`1`/`2` |
| `Boylenet-Labs/bench` (`boylenet-bench`) | `python3 -m pip install -e ".[dev]"` | `boylenet-bench opsec-check --self-test && boylenet-bench drift-check --self-test` | Offline verifier, fail-closed on NaN / drift / leaks |
| `Boylenet-Labs/triad` | Bundle checksum check | `sha256sum -c benchmarks/receipts/SHA256SUMS` | Pinned receipts + RAPL non-wall disclosure |
| `Boylenet-Labs/turing` | Bundle checksum check | `sha256sum -c benchmarks/receipts/SHA256SUMS && pytest -v` | 53 pinned receipts, standalone OPSEC test |
| `Boylenet-Labs/fabric` | Template verification | `make crc32c && pytest -v && ruff check --no-cache .` | Fail-closed unpopulated placeholder gate |
| `Boylenet-Labs/multipath` | Bundle checksum check | `sha256sum -c benchmarks/receipts/SHA256SUMS && pytest -v` | Immutable negative control preserved |
| `boylenet-ecosystem` *(forthcoming)* | `python3 -m pip install -e .` *(when published)* | `boylenet-ecosystem demo-pipeline --json` | Offline, zero runtime deps, missing peers -> `COULD_NOT_LOOK` |
| `observatory` *(forthcoming)* | `python3 -m pip install -e ".[dev]"` *(when published)* | `pytest -v && mypy --strict src tests` | Zero network calls, `>= 60 s` delay buffer enforced |

---

## Power & Measurement Conventions

| Meter Source | `provenance_class` | `includes_wall_overhead` | Grid Default Multiplier |
| --- | --- | --- | ---: |
| `wall_ups` | `wall` | `true` | `1.00x` |
| `pdu_outlet` / `redfish_psu` | `wall` | `true` | `1.02x` |
| `external_wall_meter` | `wall` | `true` | `1.00x` |
| `rapl_psys` | `silicon` | `false` | `1.15x` |
| `nvml_board` | `silicon` | `false` | `1.25x` |
| `rapl_pkg` | `silicon` | `false` | `1.30x` |
| `tdp_fallback` (grid only) | fallback | n/a | `1.00x` of declared TDP |

> Silicon counters (`rapl_pkg`, `rapl_psys`, `nvml_board`) exclude external AC/PSU losses and must never be reported as wall power. Memory capacities use exact IEC binary units (`1 GiB = 1,024 MiB`).

---

## Explore This Showcase Kit

- **Architecture diagram:** [`assets/boylenet_ecosystem_architecture.svg`](../assets/boylenet_ecosystem_architecture.svg)
- **Interactive offline tour:** [`walkthrough/ecosystem_interactive_tour.html`](../walkthrough/ecosystem_interactive_tour.html)
- **OPSEC & integrity gate:** [`scripts/verify_opsec_gate.py`](../scripts/verify_opsec_gate.py)
- **Automated verification suite:** [`tests/test_showcase_opsec_and_integrity.py`](../tests/test_showcase_opsec_and_integrity.py)
- **Checksum manifest:** [`SHA256SUMS.txt`](../SHA256SUMS.txt)
