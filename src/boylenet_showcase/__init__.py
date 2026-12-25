"""Boylenet-Labs zero-network receipt verifier and telemetry summary card generator."""

from __future__ import annotations

from .canonical import (
    StrictJsonError,
    canonical_compact_sha256,
    canonical_rfc8785_json,
    canonical_rfc8785_sha256,
    load_json_file_strict,
    loads_strict_json,
    seal_receipt,
    verify_receipt_digest,
)
from .card_generator import (
    CARD_BUNDLE_SCHEMA,
    REQUIRED_CSP,
    CardGenerationError,
    CardVerificationReport,
    render_summary_card,
    verify_summary_card,
    verify_summary_card_file,
)
from .fixtures_data import (
    build_synthetic_e35_receipt,
    build_synthetic_outrigger_receipt,
)
from .opsec import (
    ExternalRefFinding,
    OpsecFinding,
    scan_html_external_references,
    scan_text_opsec,
)
from .validator import (
    E35_SCHEMA_VERSION,
    ECOSYSTEM_RECEIPT_SCHEMA,
    OUTRIGGER_SCHEMA,
    ValidationIssue,
    ValidationResult,
    validate_e35_receipt,
    validate_ecosystem_receipt,
    validate_outrigger_receipt,
    validate_receipt,
    validate_receipt_file,
)

__version__ = "0.2.0"

__all__ = [
    "CARD_BUNDLE_SCHEMA",
    "E35_SCHEMA_VERSION",
    "ECOSYSTEM_RECEIPT_SCHEMA",
    "OUTRIGGER_SCHEMA",
    "REQUIRED_CSP",
    "CardGenerationError",
    "CardVerificationReport",
    "ExternalRefFinding",
    "OpsecFinding",
    "StrictJsonError",
    "ValidationIssue",
    "ValidationResult",
    "__version__",
    "build_synthetic_e35_receipt",
    "build_synthetic_outrigger_receipt",
    "canonical_compact_sha256",
    "canonical_rfc8785_json",
    "canonical_rfc8785_sha256",
    "load_json_file_strict",
    "loads_strict_json",
    "render_summary_card",
    "scan_html_external_references",
    "scan_text_opsec",
    "seal_receipt",
    "validate_e35_receipt",
    "validate_ecosystem_receipt",
    "validate_outrigger_receipt",
    "validate_receipt",
    "validate_receipt_file",
    "verify_receipt_digest",
    "verify_summary_card",
    "verify_summary_card_file",
]
