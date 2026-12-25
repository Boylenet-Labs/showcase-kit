#!/usr/bin/env python3
"""Fail-closed OPSEC, XML/SVG, zero-network HTML, and relative-link gate scanner.

Pure Python standard library (zero runtime dependencies). Designed so the scanner
source itself embeds zero private IPs, zero usernames, zero emails, and zero tokens.

Usage:
    python3 scripts/verify_opsec_gate.py --strict .
    python3 scripts/verify_opsec_gate.py --strict --json .
    python3 scripts/verify_opsec_gate.py --self-test
"""

from __future__ import annotations

import argparse
import html.parser
import ipaddress
import json
import re
import sys
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Final

SKIP_DIRS: Final[frozenset[str]] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
    }
)

CACHE_DIRS: Final[frozenset[str]] = frozenset(
    {
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
)

TEXT_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {
        ".md",
        ".txt",
        ".svg",
        ".html",
        ".htm",
        ".py",
        ".toml",
        ".json",
        ".yaml",
        ".yml",
        ".css",
        ".js",
        ".cfg",
        ".ini",
        ".env",
        ".sh",
        ".pem",
        ".key",
        ".xml",
        ".csv",
        ".tsv",
    }
)

HTML_EXTENSIONS: Final[frozenset[str]] = frozenset({".html", ".htm"})
SVG_EXTENSIONS: Final[frozenset[str]] = frozenset({".svg"})
MD_EXTENSIONS: Final[frozenset[str]] = frozenset({".md"})

_SAFE_SVG_XMLNS: Final[tuple[str, ...]] = (
    'xmlns="http://www.w3.org/2000/svg"',
    "xmlns='http://www.w3.org/2000/svg'",
)

_IPV4_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![\d.])(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?!\d|\.\d)"
)

_MASKED_LAN_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![\w.])(?:10|172|192)\.(?:(?:\d{1,3}|[xX*]{1,3})\.){2}"
    r"(?:\d{1,3}|[xX*]{1,3})(?!\w|\.\d|\.[xX*])"
)

_IPV6_CANDIDATE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?i)(?<![0-9a-f:])(?:fe[89ab][0-9a-f]|f[cd][0-9a-f]{2}):"
    r"(?::|[0-9a-f]{0,4}:)[0-9a-f:.]*(?:%[A-Za-z0-9_.-]+)?"
)

_USER_HOME_RE: Final[re.Pattern[str]] = re.compile(
    r"(?i)(?<![A-Za-z0-9_])/(?:home|Users)/[A-Za-z0-9._-]+"
)
_ROOT_PATH_RE: Final[re.Pattern[str]] = re.compile(r"(?<![A-Za-z0-9_])/root/[A-Za-z0-9._-]+")
_WIN_USER_RE: Final[re.Pattern[str]] = re.compile(r"(?i)\b[A-Z]:\\Users\\[A-Za-z0-9._-]+")

_EMAIL_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9.-])"
)

_MAC_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:])"
)

_INTERNAL_DNS_RE: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b[a-z0-9-]+\.(?:local|lan|home\.arpa|internal|corp)\b"
)

_PRIVATE_KEY_RE: Final[re.Pattern[str]] = re.compile(
    r"-----BEGIN (?:RSA |OPENSSH |EC |DSA |ENCRYPTED )?PRIVATE KEY-----"
)

_GH_TOKEN_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"
)
_GOOGLE_API_KEY_RE: Final[re.Pattern[str]] = re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")
_HF_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")
_SK_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")
_AWS_KEY_RE: Final[re.Pattern[str]] = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_SLACK_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")
_JWT_RE: Final[re.Pattern[str]] = re.compile(
    r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
)
_COOKIE_HDR_RE: Final[re.Pattern[str]] = re.compile(
    r"(?im)^\s*(?:set-)?cookie\s*:\s*[^\s;=]+=[^\s;]{8,}"
)
_BEARER_TOKEN_RE: Final[re.Pattern[str]] = re.compile(
    r"(?i)\bauthorization\s*:\s*bearer\s+[A-Za-z0-9._-]{16,}"
)
_SECRET_ASSIGN_RE: Final[re.Pattern[str]] = re.compile(
    r"""(?i)\b(?:api_key|access_token|auth_token|session_id|password|client_secret)"""
    r"""\s*[:=]\s*["'][A-Za-z0-9._/+=-]{12,}["']"""
)

_SERIAL_CONTEXT_RE: Final[re.Pattern[str]] = re.compile(
    r"""(?i)\b(?:service[_ -]?tag|serial(?:[_ -]?number)?|asset[_ -]?tag|"""
    r"""bmc[_ -]?serial|chassis[_ -]?serial|express[_ -]?service[_ -]?code)"""
    r"""\s*[:=]\s*["']?([A-Za-z0-9-]{5,16})["']?"""
)
_SAFE_SERIAL_PLACEHOLDERS: Final[frozenset[str]] = frozenset(
    {"redacted", "none", "null", "unavailable", "unknown", "placeholder", "example"}
)
_DELL_ADJACENT_TAG_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(?i:dell|poweredge)\b.{0,40}?(?<![A-Za-z0-9])"
    r"((?=[A-Z0-9]{7}(?![A-Za-z0-9]))(?=[A-Z0-9]*[A-Z])(?=[A-Z0-9]*[0-9])[A-Z0-9]{7})"
)
_STANDALONE_TAG_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9_/-])(?=[A-Z0-9]{7}(?![A-Za-z0-9_/-]))(?=[A-Z0-9]*[A-Z])(?=[A-Z0-9]*[0-9])[A-Z0-9]{7}"
)
_TAG_SAFE_PREFIXES: Final[tuple[str, ...]] = (
    "RFC",
    "NPU",
    "IEC",
    "SHA",
    "ISO",
    "UTC",
    "PCI",
    "USB",
    "NEC",
    "AWS",
    "SSE",
    "AVX",
    "INT",
    "TLS",
    "AES",
    "CPU",
    "GPU",
    "DDR",
    "MEM",
    "PDU",
    "UPS",
    "SM7",
    "FP1",
    "FP3",
)

_HTTP_URL_RE: Final[re.Pattern[str]] = re.compile(r"(?i)\bhttps?://[^\s\"'<>)]+")
_PROTO_REL_ATTR_RE: Final[re.Pattern[str]] = re.compile(
    r"""(?i)(?:href|src|xlink:href)\s*=\s*["']//[^/"']"""
)
_CSS_EXT_URL_RE: Final[re.Pattern[str]] = re.compile(r"""(?i)url\(\s*["']?(?:https?:|//)""")
_XML_DANGEROUS_DECL_RE: Final[re.Pattern[str]] = re.compile(
    r"(?is)<!(?:ENTITY|DOCTYPE\s+[^>]+(?:SYSTEM|PUBLIC))"
)
_SVG_TAG_RE: Final[re.Pattern[str]] = re.compile(r"<[^>]+>")
_SVG_ATTR_EVENT_IN_TAG_RE: Final[re.Pattern[str]] = re.compile(r"(?i)\s(on[a-z]{2,})\s*=")
_SVG_EVENT_NAME_RE: Final[re.Pattern[str]] = re.compile(r"^on[a-z]{2,}$")
_SVG_FORBIDDEN_URI_TEXT_RE: Final[re.Pattern[str]] = re.compile(
    r"""(?i)(?:(?:href|src|xlink:href|action|formaction|from|to|values)\s*=\s*["']\s*"""
    r"""(javascript|data):|url\(\s*["']?\s*(javascript|data):)"""
)
_SVG_CSS_FORBIDDEN_URI_RE: Final[re.Pattern[str]] = re.compile(
    r"""(?i)url\(\s*["']?\s*(javascript|data):"""
)

_FENCE_RE: Final[re.Pattern[str]] = re.compile(r"```.*?```", re.DOTALL)
_INLINE_CODE_RE: Final[re.Pattern[str]] = re.compile(r"`[^`\n]+`")
_MD_LINK_RE: Final[re.Pattern[str]] = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")

# RFC 1918, RFC 6598, loopback, and link-local ranges as integer bounds (zero literal IPs).
_PRIVATE_IPV4_RANGES: Final[tuple[tuple[int, int], ...]] = (
    (0x0A000000, 0x0AFFFFFF),
    (0x64400000, 0x647FFFFF),
    (0x7F000000, 0x7FFFFFFF),
    (0xA9FE0000, 0xA9FEFFFF),
    (0xAC100000, 0xAC1FFFFF),
    (0xC0A80000, 0xC0A8FFFF),
)


@dataclass(frozen=True, slots=True)
class Finding:
    """Single fail-closed gate violation with redacted diagnostic detail."""

    path: str
    code: str
    detail: str


class _HtmlLinkParser(html.parser.HTMLParser):
    """Collect local HTML resource references without evaluating scripts."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.refs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_keys = {"href", "src"} if tag in {"a", "img", "script", "link", "iframe"} else set()
        for key, value in attrs:
            if key in attr_keys and value:
                self.refs.append(value.strip())


def _is_scannable_text_file(path: Path) -> bool:
    suffix = path.suffix.lower()
    name_lower = path.name.lower()
    return (
        suffix in TEXT_EXTENSIONS
        or suffix == ""
        or name_lower == ".env"
        or name_lower.startswith(".env.")
    )


def _is_private_ipv4(raw_ip: str) -> bool:
    try:
        a, b, c, d = (int(part) for part in raw_ip.split("."))
    except ValueError:
        return False
    ip_int = (a << 24) | (b << 16) | (c << 8) | d
    return any(lo <= ip_int <= hi for lo, hi in _PRIVATE_IPV4_RANGES)


def _is_private_ipv6(raw_ip: str) -> bool:
    addr_part = raw_ip.split("%", 1)[0].rstrip(".")
    try:
        addr = ipaddress.IPv6Address(addr_part)
    except ValueError:
        return False
    ip_int = int(addr)
    is_ula = (ip_int >> 121) == 0x7E
    is_link_local = (ip_int >> 118) == 0x3FA
    return is_ula or is_link_local


def _strip_safe_svg_xmlns(text: str) -> str:
    cleaned = text
    for ns in _SAFE_SVG_XMLNS:
        cleaned = cleaned.replace(ns, "")
    return cleaned


def _find_svg_forbidden_uri_scheme(value: str) -> str | None:
    compact = re.sub(r"[\s\x00-\x1f]+", "", value).lower()
    for scheme in ("javascript", "data"):
        if compact.startswith(f"{scheme}:"):
            return scheme
    css_match = _SVG_CSS_FORBIDDEN_URI_RE.search(value)
    if css_match is not None:
        return css_match.group(1).lower()
    return None


def scan_text(
    text: str,
    *,
    rel_path: str,
    is_html: bool = False,
    is_svg: bool = False,
    allow_noreply_email: bool = False,
) -> list[Finding]:
    """Scan UTF-8 text content for OPSEC leaks and forbidden external URLs."""
    findings: list[Finding] = []

    def add(code: str, detail: str) -> None:
        findings.append(Finding(path=rel_path, code=code, detail=detail))

    for match in _IPV4_RE.finditer(text):
        if _is_private_ipv4(match.group(0)):
            add("private_ipv4", "disallowed RFC1918/RFC6598/loopback/link-local IPv4 detected")
            break

    for match in _MASKED_LAN_RE.finditer(text):
        if any(ch in "xX*" for ch in match.group(0)):
            add("masked_lan_ip", "masked private LAN IPv4 pattern detected")
            break

    for match in _IPV6_CANDIDATE_RE.finditer(text):
        if _is_private_ipv6(match.group(0)):
            add(
                "private_ipv6",
                "disallowed IPv6 ULA (RFC 4193) or link-local (RFC 4291) address detected",
            )
            break

    if _USER_HOME_RE.search(text):
        add("user_home_path", "user home directory path detected")
    if _ROOT_PATH_RE.search(text):
        add("root_home_path", "root home directory path detected")
    if _WIN_USER_RE.search(text):
        add("windows_user_path", "Windows user directory path detected")

    for match in _EMAIL_RE.finditer(text):
        addr = match.group(0).lower()
        if allow_noreply_email and addr.endswith("@users.noreply.github.com"):
            continue
        add("email_address", "email address detected (redacted)")
        break

    if _MAC_RE.search(text):
        add("mac_address", "MAC address detected")
    if _INTERNAL_DNS_RE.search(text):
        add("internal_dns_suffix", "internal DNS suffix detected")

    for code, pattern, detail in (
        ("private_key", _PRIVATE_KEY_RE, "private key block header detected"),
        ("token_github", _GH_TOKEN_RE, "GitHub token prefix detected"),
        ("token_google_api", _GOOGLE_API_KEY_RE, "Google API key prefix detected"),
        ("token_huggingface", _HF_TOKEN_RE, "Hugging Face token prefix detected"),
        ("token_sk", _SK_TOKEN_RE, "API secret key prefix detected"),
        ("token_aws", _AWS_KEY_RE, "AWS access key prefix detected"),
        ("token_slack", _SLACK_TOKEN_RE, "Slack token prefix detected"),
        ("token_jwt", _JWT_RE, "JWT bearer token detected"),
        ("cookie_header", _COOKIE_HDR_RE, "Cookie header with value detected"),
        ("bearer_auth", _BEARER_TOKEN_RE, "Authorization Bearer header detected"),
        ("secret_assignment", _SECRET_ASSIGN_RE, "hardcoded secret assignment detected"),
    ):
        if pattern.search(text):
            add(code, detail)

    for match in _SERIAL_CONTEXT_RE.finditer(text):
        val = match.group(1).lower()
        if val not in _SAFE_SERIAL_PLACEHOLDERS and any(ch.isdigit() for ch in val):
            add("labeled_serial_or_tag", "labeled hardware serial or service tag detected")
            break

    dell_found = False
    for match in _DELL_ADJACENT_TAG_RE.finditer(text):
        token = match.group(1)
        if token.startswith(_TAG_SAFE_PREFIXES):
            continue
        add("dell_service_tag", "Dell-adjacent 7-char service tag pattern detected")
        dell_found = True
        break

    if not dell_found:
        for match in _STANDALONE_TAG_RE.finditer(text):
            token = match.group(0)
            if token.startswith(_TAG_SAFE_PREFIXES):
                continue
            add(
                "dell_service_tag_candidate",
                f"7-char uppercase alphanumeric tag ({token[:2]}*****)",
            )
            break

    if is_svg or is_html:
        url_text = _strip_safe_svg_xmlns(text) if is_svg else text
        if _HTTP_URL_RE.search(url_text):
            add("external_http_url", "external http(s) URL forbidden inside local HTML/SVG")
        if _PROTO_REL_ATTR_RE.search(url_text) or _CSS_EXT_URL_RE.search(url_text):
            add(
                "external_protocol_relative_url",
                "external URL reference forbidden inside HTML/SVG",
            )

    if is_svg:
        for tag_match in _SVG_TAG_RE.finditer(text):
            for ev_match in _SVG_ATTR_EVENT_IN_TAG_RE.finditer(tag_match.group(0)):
                attr = ev_match.group(1).lower()
                add("svg_event_handler", f"forbidden SVG event handler attribute '{attr}'")
        for uri_match in _SVG_FORBIDDEN_URI_TEXT_RE.finditer(text):
            scheme = (uri_match.group(1) or uri_match.group(2)).lower()
            add("svg_forbidden_uri", f"forbidden {scheme}: URI inside SVG")

    return list(dict.fromkeys(findings))


def validate_svg_file(path: Path, rel_path: str, text: str) -> list[Finding]:
    """Parse SVG as strict XML and reject unsafe entities, scripts, handlers, or URIs."""
    del path
    findings: list[Finding] = []
    if _XML_DANGEROUS_DECL_RE.search(text):
        findings.append(
            Finding(path=rel_path, code="svg_unsafe_xml_decl", detail="DOCTYPE/ENTITY forbidden")
        )
        return findings

    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        findings.append(
            Finding(path=rel_path, code="svg_invalid_xml", detail=f"XML parse error: {exc}")
        )
        return findings

    local_tag = root.tag.split("}", 1)[-1]
    if local_tag != "svg":
        findings.append(
            Finding(
                path=rel_path,
                code="svg_wrong_root",
                detail=f"expected <svg>, got <{local_tag}>",
            )
        )
    if "viewBox" not in root.attrib:
        findings.append(
            Finding(
                path=rel_path,
                code="svg_missing_viewbox",
                detail="SVG missing viewBox attribute",
            )
        )

    for elem in root.iter():
        elem_tag = elem.tag.split("}", 1)[-1].lower()
        if elem_tag in {"script", "foreignobject"}:
            findings.append(
                Finding(
                    path=rel_path,
                    code="svg_forbidden_element",
                    detail=f"<{elem_tag}> forbidden",
                )
            )
        for attr_name, attr_val in elem.attrib.items():
            attr_local = attr_name.split("}", 1)[-1].lower()
            if _SVG_EVENT_NAME_RE.fullmatch(attr_local):
                findings.append(
                    Finding(
                        path=rel_path,
                        code="svg_event_handler",
                        detail=f"forbidden SVG event handler attribute '{attr_local}'",
                    )
                )
            scheme = _find_svg_forbidden_uri_scheme(attr_val)
            if scheme is not None:
                findings.append(
                    Finding(
                        path=rel_path,
                        code="svg_forbidden_uri",
                        detail=f"forbidden {scheme}: URI inside SVG",
                    )
                )
        if elem_tag == "style" and elem.text:
            for css_match in _SVG_CSS_FORBIDDEN_URI_RE.finditer(elem.text):
                scheme = css_match.group(1).lower()
                findings.append(
                    Finding(
                        path=rel_path,
                        code="svg_forbidden_uri",
                        detail=f"forbidden {scheme}: URI inside SVG",
                    )
                )
    return list(dict.fromkeys(findings))


def _check_relative_target(
    *,
    raw_target: str,
    source_file: Path,
    root_dir: Path,
    rel_path: str,
    code: str,
) -> Finding | None:
    target = raw_target.strip()
    if not target or target.startswith(("#", "data:", "mailto:", "urn:")):
        return None
    lower = target.lower()
    if lower.startswith(("http://", "https://", "javascript:", "//")):
        return None

    clean = target.split("#", 1)[0].split("?", 1)[0]
    if not clean:
        return None

    resolved = (source_file.parent / clean).resolve()
    root_resolved = root_dir.resolve()
    try:
        resolved.relative_to(root_resolved)
    except ValueError:
        return Finding(
            path=rel_path,
            code=code,
            detail=f"relative link escapes kit root: {clean}",
        )
    if not resolved.exists():
        return Finding(
            path=rel_path,
            code=code,
            detail=f"broken relative link target: {clean}",
        )
    return None


def validate_markdown_links(path: Path, root_dir: Path, rel_path: str, text: str) -> list[Finding]:
    """Verify every relative Markdown link and image resolves inside root_dir."""
    findings: list[Finding] = []
    stripped = _FENCE_RE.sub("", text)
    stripped = _INLINE_CODE_RE.sub("", stripped)
    for match in _MD_LINK_RE.finditer(stripped):
        finding = _check_relative_target(
            raw_target=match.group(1),
            source_file=path,
            root_dir=root_dir,
            rel_path=rel_path,
            code="broken_relative_link",
        )
        if finding is not None:
            findings.append(finding)
    return findings


def validate_html_links(path: Path, root_dir: Path, rel_path: str, text: str) -> list[Finding]:
    """Verify every relative HTML href/src resolves inside root_dir."""
    parser = _HtmlLinkParser()
    parser.feed(text)
    findings: list[Finding] = []
    for ref in parser.refs:
        finding = _check_relative_target(
            raw_target=ref,
            source_file=path,
            root_dir=root_dir,
            rel_path=rel_path,
            code="broken_relative_link",
        )
        if finding is not None:
            findings.append(finding)
    return findings


def scan_directory(
    root_dir: Path,
    *,
    strict: bool = True,
    allow_noreply_email: bool = False,
) -> tuple[int, list[Finding]]:
    """Scan all eligible files inside root_dir; return (files_scanned, findings)."""
    if not root_dir.exists() or not root_dir.is_dir():
        return 0, [
            Finding(path=str(root_dir), code="invalid_root", detail="root directory missing")
        ]

    findings: list[Finding] = []
    files_scanned = 0

    for item in sorted(root_dir.rglob("*")):
        rel = item.relative_to(root_dir)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        if any(part in CACHE_DIRS for part in rel.parts[:-1]):
            continue

        rel_str = rel.as_posix()

        if item.is_symlink():
            findings.append(
                Finding(path=rel_str, code="symlink_forbidden", detail="symlinks disallowed in kit")
            )
            continue

        if item.is_dir():
            if item.name in CACHE_DIRS and strict:
                findings.append(
                    Finding(
                        path=rel_str,
                        code="residual_cache_dir",
                        detail=f"residual cache directory '{item.name}' forbidden in strict mode",
                    )
                )
            continue

        if not item.is_file():
            continue

        if not _is_scannable_text_file(item):
            continue

        files_scanned += 1
        try:
            text = item.read_text(encoding="utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            findings.append(
                Finding(path=rel_str, code="invalid_utf8", detail=f"UTF-8 decode error: {exc}")
            )
            continue

        suffix = item.suffix.lower()
        is_html = suffix in HTML_EXTENSIONS
        is_svg = suffix in SVG_EXTENSIONS
        findings.extend(
            scan_text(
                text,
                rel_path=rel_str,
                is_html=is_html,
                is_svg=is_svg,
                allow_noreply_email=allow_noreply_email,
            )
        )
        if is_svg:
            findings.extend(validate_svg_file(item, rel_str, text))
        if suffix in MD_EXTENSIONS:
            findings.extend(validate_markdown_links(item, root_dir, rel_str, text))
        if is_html:
            findings.extend(validate_html_links(item, root_dir, rel_str, text))

    if strict and files_scanned == 0:
        findings.append(
            Finding(path=".", code="empty_scan", detail="no eligible files scanned in strict mode")
        )
    return files_scanned, list(dict.fromkeys(findings))


def run_self_test() -> int:
    """Execute dynamic positive and negative controls with zero hardcoded secrets."""
    bad_ip_a = ".".join(["10", "0", "4", "12"])
    bad_ip_b = ".".join(["192", "168", "1", "55"])
    bad_masked = ".".join(["192", "168", "xx", "xx"])
    bad_ipv6_ll = "fe" + "80::1"
    bad_ipv6_ula = "fd" + "00::42"
    bad_home = "/" + "home" + "/" + "exampleuser"
    bad_email = "person" + "@" + "example" + ".org"
    bad_tag = "J4" + "R8" + "P3" + "Q"
    bad_gh = "gh" + "p_" + "A" * 24
    bad_gh_pat = "github_" + "pat_" + "A" * 22 + "_" + "B" * 24
    bad_google = "AI" + "za" + "Sy" + "C" * 33
    bad_hf = "h" + "f_" + "D" * 34
    bad_url = "ht" + "tps://" + "cdn.example.invalid/font.css"
    bad_cookie = "Cookie: session" + "=abcdef1234567890"
    bad_svg_onload = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10" onload="x()"/>'
    bad_svg_js = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10">'
        '<a href="' + "java" + 'script:x()">a</a></svg>'
    )
    bad_svg_data = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10">'
        '<image href="' + "da" + 'ta:text/html,x"/></svg>'
    )

    cases: list[tuple[str, str, bool, bool, str]] = [
        ("rfc1918_10", f"host={bad_ip_a}", False, False, "private_ipv4"),
        ("rfc1918_192", f"host={bad_ip_b}", False, False, "private_ipv4"),
        ("masked_lan_multi", f"net={bad_masked}", False, False, "masked_lan_ip"),
        ("ipv6_link_local", f"host={bad_ipv6_ll}", False, False, "private_ipv6"),
        ("ipv6_ula", f"host={bad_ipv6_ula}", False, False, "private_ipv6"),
        ("home_path", f"dir={bad_home}/repo", False, False, "user_home_path"),
        ("email", f"contact {bad_email}", False, False, "email_address"),
        ("dell_tag", f"node {bad_tag} ready", False, False, "dell_service_tag_candidate"),
        ("gh_token", f"tok={bad_gh}", False, False, "token_github"),
        ("gh_pat", f"tok={bad_gh_pat}", False, False, "token_github"),
        ("google_key", f"tok={bad_google}", False, False, "token_google_api"),
        ("hf_token", f"tok={bad_hf}", False, False, "token_huggingface"),
        ("cookie", bad_cookie, False, False, "cookie_header"),
        ("html_url", f'<link href="{bad_url}" rel="stylesheet">', True, False, "external_http_url"),
        ("svg_onload", bad_svg_onload, False, True, "svg_event_handler"),
        ("svg_js_uri", bad_svg_js, False, True, "svg_forbidden_uri"),
        ("svg_data_uri", bad_svg_data, False, True, "svg_forbidden_uri"),
    ]
    for name, sample, is_html, is_svg, expected_code in cases:
        found = {f.code for f in scan_text(sample, rel_path=name, is_html=is_html, is_svg=is_svg)}
        if expected_code not in found:
            print(f"SELF-TEST FAIL ({name}): expected {expected_code}, got {sorted(found)}")
            return 1

    clean_sample = (
        "Boylenet-Labs follows RFC8259, RFC8785, and NPU3720 conventions "
        "with SHA-256 digests, Dell python3 tooling, and IEC binary MiB / 1024 arithmetic."
    )
    clean_findings = scan_text(clean_sample, rel_path="clean.md")
    if clean_findings:
        print(f"SELF-TEST FAIL (clean): unexpected {clean_findings}")
        return 1

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        (tmp_path / "good.svg").write_text(
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10">'
            '<rect width="5" height="5"/></svg>',
            encoding="utf-8",
        )
        (tmp_path / "LICENSE").write_text("Apache License 2.0\n", encoding="utf-8")
        scanned, res = scan_directory(tmp_path, strict=True)
        if scanned != 2 or res:
            print(f"SELF-TEST FAIL (good dir): scanned={scanned} findings={res}")
            return 1

        (tmp_path / "__pycache__").mkdir()
        _, cache_res = scan_directory(tmp_path, strict=True)
        if not any(f.code == "residual_cache_dir" for f in cache_res):
            print(f"SELF-TEST FAIL (cache dir): expected residual_cache_dir, got {cache_res}")
            return 1

    print("SELF-TEST PASS: all positive and negative OPSEC controls verified.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fail-closed Boylenet-Labs OPSEC & integrity gate."
    )
    parser.add_argument("target", nargs="?", default=".", help="Directory to scan")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail closed on empty scans, residual cache directories, or any finding",
    )
    parser.add_argument("--json", action="store_true", help="Emit strict JSON summary")
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in positive/negative controls",
    )
    parser.add_argument(
        "--allow-noreply-email",
        action="store_true",
        help="Allow GitHub users.noreply.github.com addresses (disallowed by default)",
    )
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    target = Path(args.target)
    if not target.exists() or not target.is_dir():
        print(f"ERROR: target directory does not exist: {target}", file=sys.stderr)
        return 2

    files_scanned, findings = scan_directory(
        target,
        strict=args.strict,
        allow_noreply_email=args.allow_noreply_email,
    )
    status = "PASS" if not findings else "FAIL"

    if args.json:
        payload = {
            "status": status,
            "files_scanned": files_scanned,
            "finding_count": len(findings),
            "findings": [asdict(f) for f in findings],
        }
        print(json.dumps(payload, indent=2, sort_keys=True, allow_nan=False))
    else:
        print(f"OPSEC_GATE {status}: scanned={files_scanned} findings={len(findings)}")
        for finding in findings:
            print(f"  [{finding.code}] {finding.path}: {finding.detail}")

    return 0 if not findings else 1


if __name__ == "__main__":
    raise SystemExit(main())
