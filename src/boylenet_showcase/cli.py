"""Command-line interface for Boylenet-Labs receipt verification and offline summary cards.

Pure Python standard library (zero runtime dependencies).

Usage:
    boylenet-showcase verify <receipt.json> [...] [--json]
    boylenet-showcase render-card <receipt.json> [...] -o <card.html> [--json]
    boylenet-showcase verify-card <card.html> [--expected-receipt <receipt.json> ...] [--json]
    boylenet-showcase demo-roundtrip [--out-html <card.html>] [--json]
"""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .card_generator import (
    CardGenerationError,
    render_summary_card,
    verify_summary_card_file,
)
from .fixtures_data import (
    build_synthetic_e35_receipt,
    build_synthetic_outrigger_receipt,
)
from .validator import validate_receipt_file

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_USAGE = 2


def _atomic_write_html(target: Path, html_text: str) -> Path:
    """Atomically write UTF-8 HTML to a regular non-symlink ``.html`` file."""
    abs_target = Path(os.path.abspath(target))
    if abs_target.suffix.lower() not in {".html", ".htm"}:
        raise ValueError("output card path must end with .html or .htm")
    try:
        st_parent = os.lstat(abs_target.parent)
    except FileNotFoundError as exc:
        raise ValueError(f"output parent directory does not exist: {abs_target.parent}") from exc
    if not stat.S_ISDIR(st_parent.st_mode):
        raise ValueError(f"output parent is not a directory: {abs_target.parent}")
    try:
        st = os.lstat(abs_target)
    except FileNotFoundError:
        pass
    else:
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ValueError(f"refusing to overwrite non-regular/symlink path: {target}")

    fd, tmp_name = tempfile.mkstemp(prefix=".card_", suffix=".tmp", dir=str(abs_target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(html_text)
        os.replace(tmp_path, abs_target)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return abs_target


def _cmd_verify(args: argparse.Namespace) -> int:
    records: list[dict[str, Any]] = []
    all_ok = True
    for raw_path in args.receipts:
        path = Path(raw_path)
        _, result = validate_receipt_file(path, require_caveats=not args.allow_missing_caveats)
        if not result.ok:
            all_ok = False
        records.append({"path": str(path), **result.to_dict()})

    if args.json:
        print(
            json.dumps(
                {
                    "status": "PASS" if all_ok else "FAIL",
                    "receipt_count": len(records),
                    "results": records,
                },
                indent=2,
                sort_keys=True,
                allow_nan=False,
            )
        )
    else:
        for rec in records:
            status = "PASS" if rec["ok"] else "FAIL"
            print(
                f"[{status}] {rec['path']} | schema={rec['schema']} | "
                f"errors={rec['error_count']} caveats={rec['caveat_count']} "
                f"opsec={rec['opsec_finding_count']}"
            )
            for err in rec["errors"]:
                print(f"  ERROR [{err['code']}] {err['field']}: {err['message']}")
            for cav in rec["caveats"]:
                print(f"  CAVEAT [{cav['code']}] {cav['field']}: {cav['message']}")
    return EXIT_OK if all_ok else EXIT_FAIL


def _cmd_render_card(args: argparse.Namespace) -> int:
    receipts: list[dict[str, Any]] = []
    for raw_path in args.receipts:
        path = Path(raw_path)
        parsed, result = validate_receipt_file(path, require_caveats=not args.allow_missing_caveats)
        if not result.ok or parsed is None:
            if args.json:
                print(
                    json.dumps(
                        {"status": "FAIL", "path": str(path), "result": result.to_dict()},
                        indent=2,
                        sort_keys=True,
                        allow_nan=False,
                    )
                )
            else:
                print(f"FAIL: receipt {path} rejected before rendering:", file=sys.stderr)
                for err in result.errors:
                    print(f"  [{err.code}] {err.field}: {err.message}", file=sys.stderr)
            return EXIT_FAIL
        receipts.append(parsed)

    try:
        html_doc, report = render_summary_card(
            receipts,
            title=args.title,
            require_caveats=not args.allow_missing_caveats,
        )
        written = _atomic_write_html(Path(args.output), html_doc)
    except (CardGenerationError, ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return (
            EXIT_USAGE
            if isinstance(exc, ValueError) and not isinstance(exc, CardGenerationError)
            else EXIT_FAIL
        )

    if args.verify_roundtrip:
        disk_report = verify_summary_card_file(
            written,
            expected_receipts=receipts,
            require_caveats=not args.allow_missing_caveats,
        )
        report = disk_report

    if args.json:
        print(
            json.dumps(
                {
                    "status": "PASS" if report.ok else "FAIL",
                    "output": str(written),
                    "verification": report.to_dict(),
                },
                indent=2,
                sort_keys=True,
                allow_nan=False,
            )
        )
    else:
        print(
            f"CARD {'PASS' if report.ok else 'FAIL'}: output={written} "
            f"receipts={report.receipt_count} "
            f"external_references={report.external_references} "
            f"opsec_findings={report.opsec_findings_count} "
            f"bundle_sha256={report.bundle_sha256[:12]}"
        )
    return EXIT_OK if report.ok else EXIT_FAIL


def _cmd_verify_card(args: argparse.Namespace) -> int:
    expected: list[dict[str, Any]] | None = None
    if args.expected_receipt:
        expected = []
        for raw_path in args.expected_receipt:
            parsed, res = validate_receipt_file(
                Path(raw_path), require_caveats=not args.allow_missing_caveats
            )
            if not res.ok or parsed is None:
                print(f"ERROR: expected receipt invalid: {raw_path}", file=sys.stderr)
                return EXIT_FAIL
            expected.append(parsed)

    report = verify_summary_card_file(
        Path(args.card),
        expected_receipts=expected,
        require_caveats=not args.allow_missing_caveats,
    )
    if args.json:
        print(
            json.dumps(
                {"status": "PASS" if report.ok else "FAIL", "verification": report.to_dict()},
                indent=2,
                sort_keys=True,
                allow_nan=False,
            )
        )
    else:
        print(
            f"VERIFY_CARD {'PASS' if report.ok else 'FAIL'}: receipts={report.receipt_count} "
            f"csp_valid={report.csp_valid} "
            f"external_references={report.external_references} "
            f"opsec_findings={report.opsec_findings_count} "
            f"bundle_sha256={report.bundle_sha256[:12]}"
        )
        for err in report.errors:
            print(f"  ERROR: {err}")
    return EXIT_OK if report.ok else EXIT_FAIL


def _cmd_demo_roundtrip(args: argparse.Namespace) -> int:
    receipts = [
        build_synthetic_e35_receipt(),
        build_synthetic_outrigger_receipt(),
    ]
    try:
        html_doc, report = render_summary_card(
            receipts,
            title="Boylenet-Labs E35 + Outrigger Round-Trip Summary Card (Synthetic Fixture)",
        )
        written_path: str | None = None
        if args.out_html:
            written = _atomic_write_html(Path(args.out_html), html_doc)
            report = verify_summary_card_file(written, expected_receipts=receipts)
            written_path = str(written)
    except (CardGenerationError, ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_FAIL

    if args.json:
        print(
            json.dumps(
                {
                    "status": "PASS" if report.ok else "FAIL",
                    "output": written_path,
                    "verification": report.to_dict(),
                },
                indent=2,
                sort_keys=True,
                allow_nan=False,
            )
        )
    else:
        print(
            f"DEMO_ROUNDTRIP {'PASS' if report.ok else 'FAIL'}: receipts={report.receipt_count} "
            f"external_references={report.external_references} "
            f"opsec_findings={report.opsec_findings_count} "
            f"bundle_sha256={report.bundle_sha256[:12]}"
        )
        if written_path:
            print(f"  wrote: {written_path}")
    return EXIT_OK if report.ok else EXIT_FAIL


def build_parser() -> argparse.ArgumentParser:
    """Build the stdlib argparse parser for ``boylenet-showcase``."""
    parser = argparse.ArgumentParser(
        prog="boylenet-showcase",
        description=(
            "Zero-network Boylenet-Labs receipt verifier & telemetry summary card generator."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_verify = sub.add_parser("verify", help="Validate one or more receipt JSON files")
    p_verify.add_argument("receipts", nargs="+", help="Path(s) to receipt JSON files")
    p_verify.add_argument(
        "--allow-missing-caveats",
        action="store_true",
        help="Disable mandatory explicit caveat enforcement for raw E35 receipts",
    )
    p_verify.add_argument("--json", action="store_true", help="Emit strict JSON output")

    p_render = sub.add_parser(
        "render-card",
        help="Validate receipt(s) and emit a zero-network interactive HTML summary card",
    )
    p_render.add_argument("receipts", nargs="+", help="Path(s) to receipt JSON files")
    p_render.add_argument("-o", "--output", required=True, help="Output HTML file path")
    p_render.add_argument(
        "--title",
        default="Boylenet-Labs Verified Telemetry Summary Card",
        help="Summary card HTML title",
    )
    p_render.add_argument(
        "--verify-roundtrip",
        action="store_true",
        help="Re-read the written HTML card from disk and verify exact round-trip fidelity",
    )
    p_render.add_argument(
        "--allow-missing-caveats",
        action="store_true",
        help="Disable mandatory explicit caveat enforcement for raw E35 receipts",
    )
    p_render.add_argument("--json", action="store_true", help="Emit strict JSON output")

    p_vcard = sub.add_parser(
        "verify-card",
        help="Verify an offline HTML summary card (CSP, external_references == 0, OPSEC, digests)",
    )
    p_vcard.add_argument("card", help="Path to generated HTML summary card")
    p_vcard.add_argument(
        "--expected-receipt",
        action="append",
        default=[],
        help="Optional source receipt JSON file(s) to assert exact round-trip equality",
    )
    p_vcard.add_argument(
        "--allow-missing-caveats",
        action="store_true",
        help="Disable mandatory explicit caveat enforcement for raw E35 receipts",
    )
    p_vcard.add_argument("--json", action="store_true", help="Emit strict JSON output")

    p_demo = sub.add_parser(
        "demo-roundtrip",
        help="Run built-in zero-network E35 + Outrigger synthetic round-trip verification",
    )
    p_demo.add_argument("--out-html", help="Optional path to write the rendered demo HTML card")
    p_demo.add_argument("--json", action="store_true", help="Emit strict JSON output")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning process exit status."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.command == "verify":
        return _cmd_verify(args)
    if args.command == "render-card":
        return _cmd_render_card(args)
    if args.command == "verify-card":
        return _cmd_verify_card(args)
    if args.command == "demo-roundtrip":
        return _cmd_demo_roundtrip(args)
    return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())
