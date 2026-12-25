# Boylenet-Labs Showcase Kit

> **Status: Public Release — OPSEC-Verified & Zero-Network.**
> All identifiers, receipts, and walkthrough examples in this repository are sanitized, self-contained, zero-network, and verified by the bundled fail-closed OPSEC gate.

## Contents

| Artifact | Purpose |
| --- | --- |
| [`profile/README.md`](profile/README.md) | Organization landing page introducing the live `Boylenet-Labs` repositories, the forthcoming ecosystem module, principles, and quickstart matrix |
| [`assets/boylenet_ecosystem_architecture.svg`](assets/boylenet_ecosystem_architecture.svg) | Dark/light-readable, zero-external-link SVG architecture diagram of independent repos, `boylenet.ecosystem.v1` contracts, `boylenet-grid` simulation firewall, and receipt pipeline |
| [`walkthrough/ecosystem_interactive_tour.html`](walkthrough/ecosystem_interactive_tour.html) | Zero-network, self-contained interactive walkthrough comparing standalone vs. integrated mode, full Draft 2020-12 capability/receipt/snapshot schemas, Grid policy preview, and sanitized receipts |
| [`scripts/verify_opsec_gate.py`](scripts/verify_opsec_gate.py) | Fail-closed OPSEC, XML/SVG, HTML external-URL, and relative-link verifier |
| [`tests/test_showcase_opsec_and_integrity.py`](tests/test_showcase_opsec_and_integrity.py) | Pytest suite covering positive/negative OPSEC controls, SVG validity, HTML offline invariants, links, 7/7 Draft 2020-12 contract validation, and Grid policy schema conformance |
| [`tests/fixtures/grid_policy.schema.json`](tests/fixtures/grid_policy.schema.json) | Verbatim Apache-2.0 Draft 2020-12 `grid_policy.schema.json` from `Boylenet-Labs/grid` used to validate the Tab 2 Grid policy preview |
| [`LICENSE`](LICENSE) | Apache License 2.0 governing this showcase kit |
| [`SHA256SUMS.txt`](SHA256SUMS.txt) | Verified SHA-256 digest manifest covering all tracked kit files |

## Local Verification

```bash
python3 scripts/verify_opsec_gate.py --strict .
PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q
ruff check --no-cache .
mypy --strict --no-incremental --cache-dir /dev/null scripts tests
sha256sum -c SHA256SUMS.txt
```
