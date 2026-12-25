"""Fail-closed OPSEC leak scanner and zero-external-reference HTML auditor.

Pure Python standard library (zero runtime dependencies). Designed so the module
source itself embeds zero private IPs, zero usernames, zero emails, and zero
credential literals. Never relies on ``assert`` for enforcement.
"""

from __future__ import annotations

import html.parser
import ipaddress
import json
import re
from dataclasses import dataclass
from typing import Any, Final

# RFC 1918, RFC 6598, loopback, and link-local IPv4 ranges as integer bounds.
_PRIVATE_IPV4_RANGES: Final[tuple[tuple[int, int], ...]] = (
    (0x0A000000, 0x0AFFFFFF),
    (0x64400000, 0x647FFFFF),
    (0x7F000000, 0x7FFFFFFF),
    (0xA9FE0000, 0xA9FEFFFF),
    (0xAC100000, 0xAC1FFFFF),
    (0xC0A80000, 0xC0A8FFFF),
)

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
    r"""(?i)(?:href|src|xlink:href|action|formaction)\s*=\s*["']//[^/"']"""
)
_CSS_EXT_URL_RE: Final[re.Pattern[str]] = re.compile(r"""(?i)url\(\s*["']?(?:https?:|//)""")
_CSS_IMPORT_RE: Final[re.Pattern[str]] = re.compile(r"(?i)@import\b")
_JS_NETWORK_APIS: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    ("js_fetch_call", re.compile(r"\bfetch\s*\(")),
    ("js_xhr_call", re.compile(r"\bXMLHttpRequest\b")),
    ("js_websocket_call", re.compile(r"\bWebSocket\b")),
    ("js_eventsource_call", re.compile(r"\bEventSource\b")),
    ("js_sendbeacon_call", re.compile(r"\bsendBeacon\s*\(")),
    ("js_dynamic_import", re.compile(r"\bimport\s*\(")),
    ("js_window_open", re.compile(r"\bwindow\.open\s*\(")),
)

_SVG_TAG_RE: Final[re.Pattern[str]] = re.compile(r"<[^>]+>")
_SVG_ATTR_EVENT_IN_TAG_RE: Final[re.Pattern[str]] = re.compile(r"(?i)\s(on[a-z]{2,})\s*=")
_SVG_FORBIDDEN_URI_TEXT_RE: Final[re.Pattern[str]] = re.compile(
    r"""(?i)(?:(?:href|src|xlink:href|action|formaction|from|to|values)\s*=\s*["']\s*"""
    r"""(javascript|data):|url\(\s*["']?\s*(javascript|data):)"""
)


@dataclass(frozen=True, slots=True)
class OpsecFinding:
    """Single fail-closed OPSEC finding with redacted diagnostic detail."""

    path: str
    code: str
    detail: str


@dataclass(frozen=True, slots=True)
class ExternalRefFinding:
    """Single external-reference or network-API finding inside an offline HTML card."""

    location: str
    code: str
    detail: str


class _HtmlExternalRefParser(html.parser.HTMLParser):
    """Inspect HTML tags and attributes for external references or unsafe tags."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.findings: list[ExternalRefFinding] = []
        self._in_script = False
        self._script_type = ""
        self._script_buf: list[str] = []
        self._in_style = False
        self._style_buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v or "").strip() for k, v in attrs}

        if tag_l == "base":
            self.findings.append(
                ExternalRefFinding(
                    location="<base>",
                    code="html_base_tag",
                    detail="<base> element forbidden in zero-network summary cards",
                )
            )

        if tag_l == "meta" and attr_map.get("http-equiv", "").lower() == "refresh":
            self.findings.append(
                ExternalRefFinding(
                    location="<meta>",
                    code="html_meta_refresh",
                    detail="meta http-equiv=refresh forbidden in zero-network summary cards",
                )
            )

        if tag_l in {"iframe", "object", "embed"}:
            self.findings.append(
                ExternalRefFinding(
                    location=f"<{tag_l}>",
                    code="html_embedded_external_frame",
                    detail=f"<{tag_l}> forbidden in zero-network summary cards",
                )
            )

        url_attrs = ("href", "src", "xlink:href", "action", "formaction", "poster", "data")
        for attr_key in url_attrs:
            val = attr_map.get(attr_key, "")
            if not val:
                continue
            val_l = val.lower()
            if val_l.startswith(("http://", "https://", "//", "ws://", "wss://", "ftp://")):
                self.findings.append(
                    ExternalRefFinding(
                        location=f"<{tag_l} {attr_key}>",
                        code="html_external_attr_url",
                        detail=f"external URL reference forbidden on <{tag_l} {attr_key}>",
                    )
                )
            elif tag_l in {"script", "link", "img"} and not val_l.startswith("#"):
                self.findings.append(
                    ExternalRefFinding(
                        location=f"<{tag_l} {attr_key}>",
                        code="html_external_resource_attr",
                        detail=f"external/linked resource forbidden on <{tag_l} {attr_key}>",
                    )
                )

        if tag_l == "script":
            self._in_script = True
            self._script_type = attr_map.get("type", "").lower()
            self._script_buf = []
        elif tag_l == "style":
            self._in_style = True
            self._style_buf = []

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l == "script" and self._in_script:
            script_text = "".join(self._script_buf)
            if self._script_type != "application/json":
                for code, pattern in _JS_NETWORK_APIS:
                    if pattern.search(script_text):
                        self.findings.append(
                            ExternalRefFinding(
                                location="<script>",
                                code=code,
                                detail=f"network/dynamic-load JS API forbidden ({code})",
                            )
                        )
            self._in_script = False
            self._script_type = ""
            self._script_buf = []
        elif tag_l == "style" and self._in_style:
            style_text = "".join(self._style_buf)
            if _CSS_EXT_URL_RE.search(style_text):
                self.findings.append(
                    ExternalRefFinding(
                        location="<style>",
                        code="css_external_url",
                        detail="external CSS url() reference forbidden",
                    )
                )
            if _CSS_IMPORT_RE.search(style_text):
                self.findings.append(
                    ExternalRefFinding(
                        location="<style>",
                        code="css_import",
                        detail="CSS @import forbidden in zero-network summary cards",
                    )
                )
            self._in_style = False
            self._style_buf = []

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._script_buf.append(data)
        elif self._in_style:
            self._style_buf.append(data)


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


def scan_text_opsec(
    text: str,
    *,
    rel_path: str = "<memory>",
    is_html: bool = False,
    is_svg: bool = False,
    allow_noreply_email: bool = False,
) -> list[OpsecFinding]:
    """Scan UTF-8 text for OPSEC leaks, private identifiers, secrets, and external URLs."""
    findings: list[OpsecFinding] = []

    def add(code: str, detail: str) -> None:
        findings.append(OpsecFinding(path=rel_path, code=code, detail=detail))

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


def _collect_decoded_json_opsec_parts(
    root: Any,
    *,
    max_depth: int,
) -> tuple[list[str], bool]:
    """Iteratively collect decoded keys, values, lines, and rebuilt key/value forms."""
    parts: list[str] = []
    depth_exceeded = False
    stack: list[tuple[Any, int]] = [(root, 1)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            depth_exceeded = True
            continue
        if isinstance(current, str):
            parts.append(current)
            lines = current.splitlines()
            if len(lines) > 1:
                parts.extend(line for line in lines if line)
        elif isinstance(current, dict):
            for key, value in current.items():
                key_str = key if isinstance(key, str) else str(key)
                parts.append(key_str)
                key_lines = key_str.splitlines()
                if len(key_lines) > 1:
                    parts.extend(line for line in key_lines if line)
                if isinstance(value, str):
                    parts.append(f'{key_str}="{value}"')
                    parts.append(f"{key_str}: {value}")
                    stack.append((value, depth + 1))
                elif isinstance(value, (dict, list)):
                    stack.append((value, depth + 1))
                elif isinstance(value, (int, float)) and not isinstance(value, bool):
                    parts.append(f'{key_str}="{value}"')
                    parts.append(f"{key_str}: {value}")
        elif isinstance(current, list):
            for item in current:
                if isinstance(item, (str, dict, list)):
                    stack.append((item, depth + 1))
    return parts, depth_exceeded


def scan_json_opsec(
    obj: Any,
    *,
    rel_path: str = "<memory>",
    max_depth: int = 64,
) -> list[OpsecFinding]:
    """Scan both serialized JSON and every decoded key, value, line, and key/value pair."""
    findings: list[OpsecFinding] = []
    try:
        serialized = json.dumps(obj, sort_keys=True, ensure_ascii=True, allow_nan=False)
    except (ValueError, OverflowError, RecursionError, TypeError):
        serialized = ""
    if serialized:
        findings.extend(scan_text_opsec(serialized, rel_path=rel_path))

    parts, depth_exceeded = _collect_decoded_json_opsec_parts(obj, max_depth=max_depth)
    if parts:
        findings.extend(scan_text_opsec("\n".join(parts), rel_path=rel_path))
    if depth_exceeded:
        findings.append(
            OpsecFinding(
                path=rel_path,
                code="nesting_depth_exceeded",
                detail=f"JSON nesting depth exceeds OPSEC scan limit ({max_depth})",
            )
        )
    return list(dict.fromkeys(findings))


def scan_html_external_references(html_text: str) -> list[ExternalRefFinding]:
    """Audit HTML text for external URLs, linked resources, and JS network APIs.

    A clean offline card returns an empty list (``external_references == 0``).
    """
    findings: list[ExternalRefFinding] = []
    parser = _HtmlExternalRefParser()
    parser.feed(html_text)
    parser.close()
    findings.extend(parser.findings)

    if _HTTP_URL_RE.search(html_text):
        findings.append(
            ExternalRefFinding(
                location="document",
                code="external_http_url",
                detail="http(s):// URL string forbidden anywhere in zero-network HTML card",
            )
        )
    if _PROTO_REL_ATTR_RE.search(html_text) or _CSS_EXT_URL_RE.search(html_text):
        findings.append(
            ExternalRefFinding(
                location="document",
                code="external_protocol_relative_url",
                detail="protocol-relative URL forbidden in zero-network HTML card",
            )
        )
    return list(dict.fromkeys(findings))
