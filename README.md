# Boylenet-Labs Showcase Kit

> **Status: Public Release — OPSEC-Verified & Zero-Network.**
> All identifiers, receipts, and walkthrough examples in this repository are sanitized, self-contained, zero-network, and verified by the bundled fail-closed OPSEC gate.

## Contents

| Artifact | Purpose |
| --- | --- |
| [`profile/README.md`](profile/README.md) | Organization landing page introducing the live `Boylenet-Labs` repositories, the forthcoming ecosystem module, principles, and quickstart matrix |
| [`assets/boylenet_ecosystem_architecture.svg`](assets/boylenet_ecosystem_architecture.svg) | Dark/light-readable, zero-external-link SVG architecture diagram of independent repos, `boylenet.ecosystem.v1` contracts, `boylenet-grid` simulation firewall, and receipt pipeline |
| [`walkthrough/ecosystem_interactive_tour.html`](walkthrough/ecosystem_interactive_tour.html) | Zero-network, self-contained interactive walkthrough comparing standalone vs. integrated mode, full Draft 2020-12 capability/receipt/snapshot schemas, Grid policy preview, and sanitized receipts |
| [`walkthrough/telemetry_summary_card.html`](walkthrough/telemetry_summary_card.html) | Pre-rendered zero-network interactive telemetry summary card combining Turing SM75 E35 raw-vs-clock-adjusted tables and an Outrigger fork-and-validate round-trip summary (`external_references == 0`, `OPSEC: 0 leaks`) |
| [`src/boylenet_showcase/`](src/boylenet_showcase/__init__.py) | Pure-stdlib Python 3.11+ Receipt Verifier, zero-network Interactive Telemetry Summary Card Generator, and `boylenet-showcase` CLI (`dependencies = []`) |
| [`fixtures/e35_sm75_synthetic_receipt.json`](fixtures/e35_sm75_synthetic_receipt.json) | Sanitized synthetic Turing SM75 E35 fixture (`synthetic: true`) exercising raw-vs-clock-adjusted math cross-checks, boost-inflation flags, `< 1.0x` regression disclosure, and explicit caveat enforcement |
| [`fixtures/outrigger_fork_validate_synthetic_receipt.json`](fixtures/outrigger_fork_validate_synthetic_receipt.json) | Sanitized synthetic Outrigger fork-and-validate round-trip fixture (`boylenet.outrigger.receipt/1`, `synthetic: true`, `external_references: 0`) |
| [`scripts/verify_opsec_gate.py`](scripts/verify_opsec_gate.py) | Fail-closed OPSEC, XML/SVG, HTML external-URL, and relative-link verifier |
| [`tests/test_showcase_opsec_and_integrity.py`](tests/test_showcase_opsec_and_integrity.py) | Pytest suite covering positive/negative OPSEC controls, SVG validity, HTML offline invariants, links, 7/7 Draft 2020-12 contract validation, and Grid policy schema conformance |
| [`tests/test_receipt_validator_and_cards.py`](tests/test_receipt_validator_and_cards.py) | Pytest suite covering strict RFC 8259/8785 digesting, Turing SM75 E35 math & caveat enforcement, Outrigger fork-and-validate invariants, zero-network HTML card round-trip verification (`external_references == 0`), XSS neutralization, and CLI flows |
| [`tests/fixtures/grid_policy.schema.json`](tests/fixtures/grid_policy.schema.json) | Verbatim Apache-2.0 Draft 2020-12 `grid_policy.schema.json` from `Boylenet-Labs/grid` used to validate the Tab 2 Grid policy preview |
| [`LICENSE`](LICENSE) | Apache License 2.0 governing this showcase kit |
| [`SHA256SUMS.txt`](SHA256SUMS.txt) | Verified SHA-256 digest manifest covering all tracked kit files |

## Receipt Verifier & Telemetry Summary Card CLI

```bash
# Verify sanitized E35 + Outrigger receipts (strict RFC 8259, math, caveats, RFC 8785 digests, OPSEC)
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3 -m boylenet_showcase verify \
  fixtures/e35_sm75_synthetic_receipt.json \
  fixtures/outrigger_fork_validate_synthetic_receipt.json

# Generate and round-trip verify a zero-network interactive HTML telemetry summary card
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3 -m boylenet_showcase render-card \
  fixtures/e35_sm75_synthetic_receipt.json \
  fixtures/outrigger_fork_validate_synthetic_receipt.json \
  -o /tmp/telemetry_card.html --verify-roundtrip

# Verify the bundled offline card against its source fixtures (asserts external_references == 0 & 0 OPSEC leaks)
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3 -m boylenet_showcase verify-card \
  walkthrough/telemetry_summary_card.html \
  --expected-receipt fixtures/e35_sm75_synthetic_receipt.json \
  --expected-receipt fixtures/outrigger_fork_validate_synthetic_receipt.json

# Run built-in zero-network E35 + Outrigger round-trip self-demo
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3 -m boylenet_showcase demo-roundtrip --json
```

## Local Verification

```bash
python3 scripts/verify_opsec_gate.py --strict .
PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q
ruff check --no-cache .
mypy --strict --no-incremental --cache-dir /dev/null src scripts tests
sha256sum -c SHA256SUMS.txt
```
