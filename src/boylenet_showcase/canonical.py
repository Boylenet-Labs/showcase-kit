"""Strict RFC 8259 JSON parsing and RFC 8785 canonical SHA-256 digest helpers.

Pure Python standard library with zero runtime dependencies. Never relies on
``assert`` for validation so enforcement remains identical under ``python3 -O``.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import stat
from pathlib import Path
from typing import Any, Final

MAX_JSON_BYTES: Final[int] = 16 * 1024 * 1024
MAX_JSON_DEPTH: Final[int] = 64
SHA256_HEX_LEN: Final[int] = 64
MAX_SAFE_INTEGER: Final[int] = (1 << 53) - 1


class StrictJsonError(ValueError):
    """Raised when input violates strict RFC 8259 JSON or file safety rules."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise StrictJsonError(f"Duplicate JSON object key: {key!r}")
        obj[key] = value
    return obj


def _reject_non_finite_constant(token: str) -> Any:
    raise StrictJsonError(f"Non-finite JSON numeric constant forbidden: {token!r}")


def _parse_finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise StrictJsonError(f"Non-finite JSON numeric value forbidden: {token!r}")
    return value


def _check_depth_iterative(root: Any, max_depth: int) -> None:
    """Enforce nesting limit iteratively to prevent recursion overflow."""
    stack: list[tuple[Any, int]] = [(root, 1)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise StrictJsonError(f"JSON nesting depth exceeds limit ({max_depth})")
        if isinstance(current, dict):
            for value in current.values():
                if isinstance(value, (dict, list)):
                    stack.append((value, depth + 1))
        elif isinstance(current, list):
            for item in current:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))


def loads_strict_json(
    raw: str | bytes,
    *,
    max_depth: int = MAX_JSON_DEPTH,
    max_bytes: int = MAX_JSON_BYTES,
) -> Any:
    """Decode strict RFC 8259 JSON rejecting duplicate keys, NaN/Inf, and deep nesting."""
    if isinstance(raw, bytes):
        if len(raw) > max_bytes:
            raise StrictJsonError(f"JSON payload exceeds {max_bytes} byte limit")
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise StrictJsonError(f"Invalid UTF-8 in JSON payload: {exc}") from exc
    else:
        encoded_len = len(raw.encode("utf-8"))
        if encoded_len > max_bytes:
            raise StrictJsonError(f"JSON payload exceeds {max_bytes} byte limit")
        text = raw

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite_constant,
            parse_float=_parse_finite_float,
        )
    except StrictJsonError:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError, OverflowError) as exc:
        raise StrictJsonError(f"Malformed JSON: {exc}") from exc

    _check_depth_iterative(parsed, max_depth=max_depth)
    return parsed


def read_regular_file_bytes(path: Path, *, max_bytes: int = MAX_JSON_BYTES) -> bytes:
    """Read a regular non-symlink file safely with O_NOFOLLOW and a strict size bound."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise StrictJsonError(f"Cannot safely open {path}: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise StrictJsonError(f"Refusing non-regular file: {path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise StrictJsonError(f"File exceeds {max_bytes} byte limit: {path}")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def load_json_file_strict(
    path: Path,
    *,
    max_depth: int = MAX_JSON_DEPTH,
    max_bytes: int = MAX_JSON_BYTES,
) -> tuple[Any, str]:
    """Load strict RFC 8259 JSON from disk and return ``(parsed, raw_file_sha256)``."""
    raw_bytes = read_regular_file_bytes(path, max_bytes=max_bytes)
    raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    parsed = loads_strict_json(raw_bytes, max_depth=max_depth, max_bytes=max_bytes)
    return parsed, raw_sha256


def _validate_rfc8785_str(value: str) -> str:
    """Reject lone UTF-16 surrogate code points (U+D800..U+DFFF) per RFC 8785."""
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise StrictJsonError(
            f"Invalid Unicode scalar value (lone surrogate) forbidden in RFC 8785 JSON: {exc}"
        ) from exc
    return value


def _format_rfc8785_float(value: float) -> str:
    """Format an IEEE-754 double per RFC 8785 §3.2.2.3 (ECMAScript Number::toString)."""
    fval = float(value)
    if not math.isfinite(fval):
        raise StrictJsonError(f"Non-finite float cannot be canonicalized: {value!r}")
    if fval == 0.0:
        return "0"

    sign = "-" if fval < 0.0 else ""
    text = repr(abs(fval))
    if "e" in text or "E" in text:
        mantissa, exp_str = text.lower().split("e", 1)
        exp = int(exp_str)
    else:
        mantissa = text
        exp = 0

    if "." in mantissa:
        int_part, frac_part = mantissa.split(".", 1)
        digits = int_part + frac_part
        raw_n = len(int_part) + exp
    else:
        digits = mantissa
        raw_n = len(mantissa) + exp

    stripped_leading = digits.lstrip("0")
    leading_zeros = len(digits) - len(stripped_leading)
    n = raw_n - leading_zeros
    s = stripped_leading.rstrip("0")
    k = len(s)

    if k <= n <= 21:
        body = s + ("0" * (n - k))
    elif 0 < n <= 21:
        body = f"{s[:n]}.{s[n:]}"
    elif -6 < n <= 0:
        body = f"0.{'0' * (-n)}{s}"
    else:
        exp_val = n - 1
        exp_sign = "+" if exp_val >= 0 else "-"
        mant = s if k == 1 else f"{s[0]}.{s[1:]}"
        body = f"{mant}e{exp_sign}{abs(exp_val)}"

    return f"{sign}{body}"


def _serialize_rfc8785(value: Any) -> str:
    """Recursively serialize JSON values per RFC 8785 §3.2.2 and §3.2.3."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        _validate_rfc8785_str(value)
        return json.dumps(value, ensure_ascii=False, allow_nan=False)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return _format_rfc8785_float(value)
    if isinstance(value, list):
        return "[" + ",".join(_serialize_rfc8785(item) for item in value) + "]"
    if isinstance(value, dict):
        keyed: list[tuple[bytes, str]] = []
        for key in value:
            if not isinstance(key, str):
                raise StrictJsonError(f"JSON object keys must be strings, got {type(key)!r}")
            _validate_rfc8785_str(key)
            keyed.append((key.encode("utf-16-be"), key))
        keyed.sort(key=lambda pair: pair[0])
        parts = [
            f"{json.dumps(key, ensure_ascii=False, allow_nan=False)}:"
            f"{_serialize_rfc8785(value[key])}"
            for _, key in keyed
        ]
        return "{" + ",".join(parts) + "}"
    raise StrictJsonError(f"Unsupported type for canonical JSON: {type(value)!r}")


def normalize_rfc8785(value: Any) -> Any:
    """Normalize JSON values for RFC 8785 safe whole-float, UTF-8 string, and UTF-16 key order."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        return _validate_rfc8785_str(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise StrictJsonError(f"Non-finite float cannot be canonicalized: {value!r}")
        if value == 0.0:
            return 0
        if value.is_integer() and abs(value) <= MAX_SAFE_INTEGER:
            return int(value)
        return value
    if isinstance(value, list):
        return [normalize_rfc8785(item) for item in value]
    if isinstance(value, dict):
        keyed: list[tuple[bytes, str]] = []
        for key in value:
            if not isinstance(key, str):
                raise StrictJsonError(f"JSON object keys must be strings, got {type(key)!r}")
            _validate_rfc8785_str(key)
            keyed.append((key.encode("utf-16-be"), key))
        keyed.sort(key=lambda pair: pair[0])
        return {key: normalize_rfc8785(value[key]) for _, key in keyed}
    raise StrictJsonError(f"Unsupported type for canonical JSON: {type(value)!r}")


def canonical_rfc8785_json(value: Any) -> str:
    """Serialize value to canonical RFC 8785 compact UTF-8 JSON (§3.2.2.2 / §3.2.2.3 / §3.2.3).

    Preserves printable non-ASCII Unicode characters unescaped, escapes U+0000..U+001F
    using standard short escapes or lowercase ``\\u00xx``, rejects lone surrogates,
    serializes IEEE-754 floats per ECMAScript ``Number::toString`` (§3.2.2.3), and sorts
    object keys in UTF-16 code-unit order (§3.2.3).
    """
    return _serialize_rfc8785(value)


def canonical_rfc8785_sha256(value: Any) -> str:
    """Compute canonical SHA-256 hex digest using RFC 8785 serialization."""
    payload = canonical_rfc8785_json(value).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def canonical_compact_sha256(value: Any) -> str:
    """Compute sorted-key compact JSON SHA-256 without whole-float integer coercion."""
    payload = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def is_lower_hex(value: Any, length: int) -> bool:
    """Return True if value is an exact-length lowercase hexadecimal string."""
    if not isinstance(value, str) or len(value) != length:
        return False
    return all(ch in "0123456789abcdef" for ch in value)


def seal_receipt(receipt: dict[str, Any], *, digest_field: str) -> dict[str, Any]:
    """Return a deep copy of ``receipt`` with ``digest_field`` set to canonical SHA-256."""
    sealed = copy.deepcopy(receipt)
    body = {k: v for k, v in sealed.items() if k != digest_field}
    sealed[digest_field] = canonical_rfc8785_sha256(body)
    return sealed


def verify_receipt_digest(
    receipt: dict[str, Any],
    *,
    digest_field: str,
    allow_compact_compat: bool = False,
) -> tuple[bool, str, str]:
    """Verify ``receipt[digest_field]`` against the canonical digest of the body.

    Returns ``(matched, expected_rfc8785_digest, recorded_digest_str)``.
    """
    recorded_raw = receipt.get(digest_field)
    body = {k: v for k, v in receipt.items() if k != digest_field}
    expected_rfc = canonical_rfc8785_sha256(body)
    if not is_lower_hex(recorded_raw, SHA256_HEX_LEN):
        return False, expected_rfc, str(recorded_raw or "")
    recorded = str(recorded_raw)
    if recorded == expected_rfc:
        return True, expected_rfc, recorded
    if allow_compact_compat:
        expected_compact = canonical_compact_sha256(body)
        if recorded == expected_compact:
            return True, expected_compact, recorded
    return False, expected_rfc, recorded
