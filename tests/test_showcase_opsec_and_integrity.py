"""Integrity, OPSEC gate, SVG XML, zero-network HTML, and link tests for the showcase kit."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import sys
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from jsonschema import Draft202012Validator

KIT_ROOT = Path(__file__).resolve().parent.parent
GATE_PATH = KIT_ROOT / "scripts" / "verify_opsec_gate.py"
TOUR_HTML_PATH = KIT_ROOT / "walkthrough" / "ecosystem_interactive_tour.html"
GRID_SCHEMA_PATH = KIT_ROOT / "tests" / "fixtures" / "grid_policy.schema.json"


def _load_gate() -> ModuleType:
    spec = importlib.util.spec_from_file_location("verify_opsec_gate", GATE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _extract_js_json_const(html_text: str, const_name: str) -> dict[str, Any]:
    """Decode a strict JSON object literal assigned to ``const <const_name> = {...};``."""
    marker = f"const {const_name} = "
    idx = html_text.find(marker)
    assert idx != -1, f"Could not locate {marker!r} in walkthrough HTML"
    value, _ = json.JSONDecoder().raw_decode(html_text, idx + len(marker))
    assert isinstance(value, dict), f"{const_name} must decode to a JSON object"
    return value


def _canonical_rfc8785_sha256(obj: Any) -> str:
    """Compute canonical SHA-256 digest matching RFC 8785 whole-float normalization."""

    def _norm(val: Any) -> Any:
        if isinstance(val, bool) or val is None or isinstance(val, str):
            return val
        if isinstance(val, int):
            return val
        if isinstance(val, float):
            if val.is_integer():
                return int(val)
            return val
        if isinstance(val, list):
            return [_norm(v) for v in val]
        if isinstance(val, dict):
            return {k: _norm(v) for k, v in sorted(val.items())}
        raise TypeError(f"Unsupported type: {type(val)!r}")

    payload = json.dumps(
        _norm(obj), sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


GATE = _load_gate()

REQUIRED_PROJECTS = (
    "boylenet-atlas",
    "boylenet-grid",
    "boylenet-bench",
    "boylenet-ecosystem",
    "triad",
    "turing",
    "fabric",
    "multipath",
    "observatory",
)

LIVE_GITHUB_REPOS = (
    "Boylenet-Labs/atlas",
    "Boylenet-Labs/grid",
    "Boylenet-Labs/bench",
    "Boylenet-Labs/boylenet-ecosystem",
    "Boylenet-Labs/triad",
    "Boylenet-Labs/turing",
    "Boylenet-Labs/fabric",
    "Boylenet-Labs/multipath",
    "Boylenet-Labs/usbc-net",
    "Boylenet-Labs/publications",
    "Boylenet-Labs/security-showcase",
    "Boylenet-Labs/Boylenet-Labs.github.io",
    "Boylenet-Labs/.github",
)

FORBIDDEN_NONEXISTENT_REPOS = (
    "Boylenet-Labs/boylenet-atlas",
    "Boylenet-Labs/boylenet-grid",
    "Boylenet-Labs/boylenet-bench",
    "Boylenet-Labs/observatory",
)


def test_kit_passes_strict_opsec_and_integrity_gate() -> None:
    files_scanned, findings = GATE.scan_directory(KIT_ROOT, strict=True)
    assert files_scanned >= 11
    assert findings == [], f"Unexpected gate findings: {findings}"


def test_gate_self_test_passes() -> None:
    assert GATE.run_self_test() == 0


def test_public_release_packaging_license_gitignore_and_copy() -> None:
    gitignore = (KIT_ROOT / ".gitignore").read_text(encoding="utf-8")
    for entry in (
        "__pycache__/",
        "*.py[cod]",
        ".pytest_cache/",
        ".ruff_cache/",
        ".mypy_cache/",
        ".venv/",
        "dist/",
        "build/",
    ):
        assert entry in gitignore, f".gitignore missing {entry}"

    license_text = (KIT_ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "Apache License" in license_text
    assert "Version 2.0, January 2004" in license_text

    pyproject = tomllib.loads((KIT_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = pyproject["project"]
    assert project["license"] == {"text": "Apache-2.0"}
    assert project["readme"] == "README.md"
    assert project["authors"] == [{"name": "Boylenet Labs"}]
    assert "Homepage" in project["urls"]
    assert "Repository" in project["urls"]
    assert "License :: OSI Approved :: Apache Software License" in project["classifiers"]

    retired_phrases = (
        "Private " + "Local Draft",
        "DO NOT " + "PUBLISH",
        "LOCAL " + "DRAFT",
        "staged " + "bundle",
        "Rule-style " + "OPSEC sanitizer",
    )
    release_files = (
        KIT_ROOT / "README.md",
        KIT_ROOT / "pyproject.toml",
        KIT_ROOT / "profile" / "README.md",
        KIT_ROOT / "assets" / "boylenet_ecosystem_architecture.svg",
        KIT_ROOT / "walkthrough" / "ecosystem_interactive_tour.html",
    )
    for rel_file in release_files:
        content = rel_file.read_text(encoding="utf-8")
        for phrase in retired_phrases:
            assert phrase not in content, f"{rel_file.name} still contains retired phrase"


def test_documented_pytest_invocation_suppresses_bytecode() -> None:
    """A documented pytest run must not leave __pycache__ for the strict gate to reject."""
    expected = "PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q"

    readme = (KIT_ROOT / "README.md").read_text(encoding="utf-8")
    readme_block = readme.split("## Local Verification", 1)[1]
    readme_block = readme_block.split("```bash\n", 1)[1].split("```", 1)[0]

    html_text = TOUR_HTML_PATH.read_text(encoding="utf-8")
    html_array = html_text.split("const COMMANDS = [", 1)[1].split("];", 1)[0]

    for source, commands in (
        ("README.md", readme_block.splitlines()),
        ("ecosystem_interactive_tour.html", json.loads(f"[{html_array}]")),
    ):
        pytest_commands = [cmd for cmd in commands if "pytest" in cmd]
        assert pytest_commands == [expected], f"{source}: {pytest_commands}"


def test_profile_readme_covers_all_projects_and_principles() -> None:
    text = (KIT_ROOT / "profile" / "README.md").read_text(encoding="utf-8")
    for project in REQUIRED_PROJECTS:
        assert project in text, f"profile/README.md missing project/package {project}"
    for repo in LIVE_GITHUB_REPOS:
        assert repo in text, f"profile/README.md missing live GitHub repo {repo}"
    for bad_repo in FORBIDDEN_NONEXISTENT_REPOS:
        assert bad_repo not in text, f"profile/README.md must not claim 404 repo {bad_repo}"
    assert "`sha256sum -c SHA256SUMS`" not in text, (
        "profile/README.md still contains broken root SHA256SUMS command"
    )
    assert "sha256sum -c SHA256SUMS &&" not in text, (
        "profile/README.md still contains broken root SHA256SUMS && command"
    )
    for marker in (
        "boylenet.ecosystem.v1",
        "COULD_NOT_LOOK",
        "simulation_only",
        "includes_wall_overhead",
        "RFC 8259",
        "RFC 8785",
        "boylenet_ecosystem_architecture.svg",
        "ecosystem_interactive_tour.html",
        "fail-closed OPSEC sanitizer",
        "grid admit",
        "boylenet.multipath.physical_active_active.v1",
        "| `Boylenet-Labs/atlas` | `boylenet-atlas` |",
        "| `Boylenet-Labs/grid` | `boylenet-grid` |",
        "| `Boylenet-Labs/bench` | `boylenet-bench` |",
        "| `Boylenet-Labs/boylenet-ecosystem` | `boylenet-ecosystem` |",
        "| `observatory` | Forthcoming / planned | Apache-2.0 |",
        "| `Boylenet-Labs/triad` | Bundle checksum check | "
        "`sha256sum -c benchmarks/receipts/SHA256SUMS` |",
        "| `Boylenet-Labs/turing` | Bundle checksum check | "
        "`sha256sum -c benchmarks/receipts/SHA256SUMS && pytest -v` |",
        "| `Boylenet-Labs/multipath` | Bundle checksum check | "
        "`sha256sum -c benchmarks/receipts/SHA256SUMS && pytest -v` |",
    ):
        assert marker in text, f"profile/README.md missing marker {marker}"


def test_architecture_svg_is_valid_xml_dark_light_and_offline() -> None:
    svg_path = KIT_ROOT / "assets" / "boylenet_ecosystem_architecture.svg"
    text = svg_path.read_text(encoding="utf-8")
    root = ET.fromstring(text)
    assert root.tag == "{http://www.w3.org/2000/svg}svg"
    assert "viewBox" in root.attrib
    assert "prefers-color-scheme: dark" in text
    for marker in (
        "boylenet-atlas",
        "boylenet-grid",
        "boylenet-bench",
        "boylenet-ecosystem",
        "triad",
        "turing",
        "fabric",
        "multipath",
        "observatory",
        "boylenet.ecosystem.v1",
        "simulation_only",
        "COULD_NOT_LOOK",
        "public_snapshot.v1",
        "GPL-2.0-only",
    ):
        assert marker in text, f"SVG missing marker {marker}"
    stripped = text.replace('xmlns="http://www.w3.org/2000/svg"', "")
    assert "ht" + "tp://" not in stripped.lower()
    assert "ht" + "tps://" not in stripped.lower()


def test_walkthrough_html_is_zero_network_and_complete() -> None:
    html_path = KIT_ROOT / "walkthrough" / "ecosystem_interactive_tour.html"
    text = html_path.read_text(encoding="utf-8")
    assert "default-src 'none'" in text
    assert "ht" + "tp://" not in text.lower()
    assert "ht" + "tps://" not in text.lower()
    assert "fe" + "tch(" not in text.lower()
    assert "XMLHttpRequest" not in text
    for project in REQUIRED_PROJECTS:
        assert project in text, f"HTML tour missing project {project}"
    for marker in (
        'license: "MIT"',
        'schema: "boylenet.turing.v1"',
        "boylenet.multipath.physical_active_active.v1",
        "2026-12-20T13:41:43Z",
        "pub-20261225T0600Z-b018c7d1b12c",
        "1024e1612e9c0461d05e9987bbc3ae62125c3f86e348bf2b809f9f17241b42cf",
        "bc3754c6a74888ea8faf4feea8c5047b5a063a11b2c03a727a07dee5cc5eeaa1",
        "source_artifact_sha256",
    ):
        assert marker in text, f"HTML tour missing verified marker {marker}"
    for control_id in (
        "btn-standalone",
        "btn-integrated",
        "schema-buttons",
        "sim-project",
        "safety-payload",
        "safety-policy-preview",
        "receipt-buttons",
        "inject-provenance-bug",
        "theme-toggle",
    ):
        assert f'id="{control_id}"' in text, f"HTML tour missing interactive control {control_id}"
    assert "systemd_broker_enabled" not in text
    assert "relay_hook_mode" not in text
    assert "GRID_POLICY_PREVIEW_BASE" in text
    assert "grid_policy.schema.json" in text


def test_walkthrough_embedded_schemas_validate_all_seven_examples() -> None:
    """All 3 Tab 2 schemas are full Draft 2020-12 schemas validating 7/7 embedded examples."""
    html_text = TOUR_HTML_PATH.read_text(encoding="utf-8")
    schemas = _extract_js_json_const(html_text, "SCHEMAS")
    cap_templates = _extract_js_json_const(html_text, "CAPABILITY_TEMPLATES")
    receipts = _extract_js_json_const(html_text, "RECEIPTS")

    assert set(schemas.keys()) == {"capability", "receipt", "snapshot"}
    validators: dict[str, Draft202012Validator] = {}
    for key, schema in schemas.items():
        assert isinstance(schema, dict)
        assert schema.get("additionalProperties") is False, f"{key} must keep strict allowlist"
        assert isinstance(schema.get("properties"), dict) and schema["properties"], (
            f"{key} schema must define full Draft 2020-12 properties"
        )
        Draft202012Validator.check_schema(schema)
        validators[key] = Draft202012Validator(schema)

    validated_examples = 0

    # 1-3: Capability manifest examples from Tab 2 (boylenet-grid, boylenet-atlas, boylenet-bench)
    expected_modes = {
        "boylenet-grid": "simulation_only",
        "boylenet-atlas": "offline_analysis",
        "boylenet-bench": "offline_analysis",
    }
    assert set(cap_templates.keys()) == set(expected_modes.keys())
    for project_id, exec_mode in expected_modes.items():
        tpl = cap_templates[project_id]
        manifest = {
            "schema_version": "boylenet.ecosystem.capability.v1",
            "project_id": project_id,
            "version": tpl["version"],
            "role": tpl["role"],
            "execution_mode": exec_mode,
            "side_effects": {
                "network_egress": False,
                "live_hardware_mutation": False,
                "subprocess_execution": False,
            },
            "consumes_schemas": tpl["consumes_schemas"],
            "produces_schemas": tpl["produces_schemas"],
            "power_meter_sources": tpl["power_meter_sources"],
            "legacy_adapted": tpl["legacy_adapted"],
            "source_schema": tpl["source_schema"],
            "notes": tpl["notes"],
        }
        errors = list(validators["capability"].iter_errors(manifest))
        assert errors == [], f"Capability example {project_id} failed schema: {errors}"
        validated_examples += 1

    # Advisory A2 parity: boylenet-bench matches canonical ecosystem adapter consumes_schemas/notes
    assert cap_templates["boylenet-bench"]["consumes_schemas"] == [
        "boylenet-bench/v1",
        "fabric.dual_t4_gpu_codec_ab.v1",
        "triad.v1",
        "netns-asym-bench-v1",
        "boylenet.multipath.netns_inverted_and_4modes.v1",
        "boylenet.bd.workload.v1",
    ]
    assert (
        cap_templates["boylenet-bench"]["notes"]
        == "Validates current v1 and legacy v0 receipts with strict power provenance enforcement."
    )

    # 4-6: Normalized receipt examples from Tab 3 (triad, grid, multipath)
    for receipt_key in ("triad", "grid", "multipath"):
        data = receipts[receipt_key]["data"]
        errors = list(validators["receipt"].iter_errors(data))
        assert errors == [], f"Receipt example {receipt_key} failed schema: {errors}"
        body = {k: v for k, v in data.items() if k != "payload_sha256"}
        assert data["payload_sha256"] == _canonical_rfc8785_sha256(body), (
            f"Receipt {receipt_key} payload_sha256 mismatch"
        )
        validated_examples += 1

    # 7: Observatory public_snapshot.v1 example from Tab 3
    obs_data = receipts["observatory"]["data"]
    obs_errors = list(validators["snapshot"].iter_errors(obs_data))
    assert obs_errors == [], f"Observatory snapshot failed schema: {obs_errors}"
    pre_id = {k: v for k, v in obs_data.items() if k not in {"snapshot_id", "snapshot_sha256"}}
    assert obs_data["snapshot_id"].endswith("-" + _canonical_rfc8785_sha256(pre_id)[:12])
    obs_body = {k: v for k, v in obs_data.items() if k != "snapshot_sha256"}
    assert obs_data["snapshot_sha256"] == _canonical_rfc8785_sha256(obs_body)
    validated_examples += 1

    assert validated_examples == 7

    # Fail-closed negative controls against embedded Draft 2020-12 schemas
    bad_grid_cap: dict[str, Any] = {
        "schema_version": "boylenet.ecosystem.capability.v1",
        "project_id": "boylenet-grid",
        "version": "0.1.0",
        "role": "power_admission",
        "execution_mode": "offline_analysis",
        "side_effects": {
            "network_egress": False,
            "live_hardware_mutation": False,
            "subprocess_execution": False,
        },
        "consumes_schemas": [],
        "produces_schemas": [],
        "power_meter_sources": [],
        "legacy_adapted": False,
        "source_schema": "grid.policy.1.0.0",
        "notes": "invalid mode for grid",
    }
    assert list(validators["capability"].iter_errors(bad_grid_cap)), (
        "capability schema must reject non-simulation_only boylenet-grid"
    )

    bad_sim_side_effect: dict[str, Any] = copy.deepcopy(bad_grid_cap)
    bad_sim_side_effect["execution_mode"] = "simulation_only"
    bad_sim_side_effect["side_effects"]["network_egress"] = True
    assert list(validators["capability"].iter_errors(bad_sim_side_effect)), (
        "capability schema must reject network_egress=true in simulation_only"
    )

    bad_triad = copy.deepcopy(receipts["triad"]["data"])
    bad_triad["power_provenance"][0]["includes_wall_overhead"] = True
    assert list(validators["receipt"].iter_errors(bad_triad)), (
        "receipt schema must reject includes_wall_overhead=true on silicon rapl_pkg"
    )

    bad_obs = copy.deepcopy(obs_data)
    bad_obs["unexpected_host_field"] = "forbidden"
    assert list(validators["snapshot"].iter_errors(bad_obs)), (
        "snapshot schema must reject additional properties outside exact 14-field allowlist"
    )


def test_walkthrough_grid_policy_preview_validates_against_authoritative_schema() -> None:
    """Tab 2 Grid policy preview validates against authoritative grid_policy.schema.json."""
    grid_schema = json.loads(GRID_SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(grid_schema)
    validator = Draft202012Validator(grid_schema)

    html_text = TOUR_HTML_PATH.read_text(encoding="utf-8")
    base_preview = _extract_js_json_const(html_text, "GRID_POLICY_PREVIEW_BASE")

    # Verify canonical version, strict allowlist, shadow_mode, and nested integration shape
    assert base_preview["schema_version"] == "1.0.0"
    assert "project_id" not in base_preview
    assert base_preview["defaults"]["shadow_mode"] is True
    assert base_preview["integrations"] == {
        "systemd_broker": {
            "enabled": False,
            "control_socket": "/run/boylenet-grid.sock",
        },
        "relay_hook": {
            "enabled": False,
            "mode": "disabled",
        },
    }

    # Validate all 4 interactive checkbox combinations (broker x relay) against authoritative schema
    for broker in (False, True):
        for relay in (False, True):
            candidate = copy.deepcopy(base_preview)
            candidate["integrations"]["systemd_broker"]["enabled"] = broker
            candidate["integrations"]["relay_hook"]["mode"] = "enforced" if relay else "disabled"
            errors = list(validator.iter_errors(candidate))
            assert errors == [], (
                f"Grid policy preview failed authoritative schema for "
                f"(broker={broker}, relay={relay}): {errors}"
            )

    # Verify DAG and ordering invariants expected by Boylenet-Labs/grid
    cal = base_preview["defaults"]["calibration"]
    assert float(cal["ewma_slow_alpha"]) <= float(cal["ewma_fast_alpha"])
    circuit_ids = {c["id"] for c in base_preview["circuits"]}
    for circ in base_preview["circuits"]:
        th = circ["thresholds_pct"]
        assert float(th["warn_pct"]) < float(th["shed_pct"]) < float(th["critical_pct"])
        vb = circ["voltage_bounds_v"]
        assert (
            float(vb["min_plausible_v"])
            < float(vb["brownout_derate_v"])
            <= float(circ["nominal_voltage_v"])
            < float(vb["max_plausible_v"])
        )
    for node in base_preview["nodes"]:
        tp = node["thermal_profile"]
        assert (
            float(tp["warn_temp_c"]) < float(tp["throttle_onset_c"]) < float(tp["critical_temp_c"])
        )
        feeds = node["circuit_feeds"]
        assert abs(sum(float(f["feed_share"]) for f in feeds) - 1.0) <= 1e-6
        assert all(f["circuit_id"] in circuit_ids for f in feeds)
    declared_tiers = {int(t["tier"]) for t in base_preview["priority_tiers"]}
    assert all(
        int(wc["priority_tier"]) in declared_tiers for wc in base_preview["workload_classes"]
    )

    # Negative control: retired flat preview shape must be rejected by authoritative Grid schema
    retired_flat_preview = {
        "schema_version": "grid.policy.1.0.0",
        "project_id": "boylenet-grid",
        "integrations": {
            "systemd_broker_enabled": False,
            "relay_hook_mode": "disabled",
        },
    }
    assert list(validator.iter_errors(retired_flat_preview)), (
        "authoritative Grid schema must reject retired flat preview shape"
    )


@pytest.mark.parametrize(
    ("name", "sample", "is_html", "is_svg", "expected_code"),
    [
        ("ipv4_10", "addr=" + ".".join(["10", "0", "1", "9"]), False, False, "private_ipv4"),
        ("ipv4_192", "addr=" + ".".join(["192", "168", "10", "4"]), False, False, "private_ipv4"),
        ("ipv4_172", "addr=" + ".".join(["172", "16", "5", "2"]), False, False, "private_ipv4"),
        ("ipv4_6598", "addr=" + ".".join(["100", "64", "0", "7"]), False, False, "private_ipv4"),
        ("ipv4_lo", "addr=" + ".".join(["127", "0", "0", "1"]), False, False, "private_ipv4"),
        ("masked_lan", "net=" + ".".join(["192", "168", "x", "12"]), False, False, "masked_lan_ip"),
        (
            "masked_lan_multi",
            "net=" + ".".join(["192", "168", "xx", "xx"]),
            False,
            False,
            "masked_lan_ip",
        ),
        (
            "masked_lan_star",
            "net=" + ".".join(["10", "0", "**", "***"]),
            False,
            False,
            "masked_lan_ip",
        ),
        ("ipv6_fe80", "addr=" + "fe" + "80::1", False, False, "private_ipv6"),
        ("ipv6_fe80_zone", "addr=" + "fe" + "80::a1b2%eth0", False, False, "private_ipv6"),
        ("ipv6_fc00", "addr=" + "fc" + "00::1", False, False, "private_ipv6"),
        ("ipv6_fd00", "addr=" + "fd" + "00::42", False, False, "private_ipv6"),
        ("ipv6_fd_ula", "addr=[" + "fd" + "12:3456:789a::1]:8080", False, False, "private_ipv6"),
        ("home_unix", "p=/" + "home" + "/alice/proj", False, False, "user_home_path"),
        ("home_mac", "p=/" + "Users" + "/alice/proj", False, False, "user_home_path"),
        ("home_root", "p=/" + "root" + "/secret", False, False, "root_home_path"),
        ("home_win", "p=C:\\" + "Users" + "\\alice\\doc", False, False, "windows_user_path"),
        ("email", "mail=" + "alice" + "@" + "example" + ".org", False, False, "email_address"),
        (
            "mac",
            "hw=" + ":".join(["aa", "bb", "cc", "dd", "ee", "ff"]),
            False,
            False,
            "mac_address",
        ),
        ("int_dns", "host=node." + "home" + ".arpa", False, False, "internal_dns_suffix"),
        ("pem", "-----BEGIN " + "PRIVATE KEY-----", False, False, "private_key"),
        ("gh", "k=" + "gh" + "p_" + "Z" * 24, False, False, "token_github"),
        (
            "gh_pat",
            "k=" + "github_" + "pat_" + "A" * 22 + "_" + "B" * 24,
            False,
            False,
            "token_github",
        ),
        ("google_aiza", "k=" + "AI" + "za" + "Sy" + "C" * 33, False, False, "token_google_api"),
        ("hf_token", "k=" + "h" + "f_" + "D" * 34, False, False, "token_huggingface"),
        ("sk", "k=" + "sk" + "-" + "A" * 24, False, False, "token_sk"),
        ("aws", "k=" + "AK" + "IA" + "0" * 16, False, False, "token_aws"),
        ("slack", "k=" + "xo" + "xb-1234567890-abcdef", False, False, "token_slack"),
        (
            "jwt",
            ".".join(["eyJ" + "a" * 12, "eyJ" + "b" * 12, "c" * 12]),
            False,
            False,
            "token_jwt",
        ),
        ("cookie", "Cookie: sid" + "=abcdef123456789", False, False, "cookie_header"),
        (
            "bearer",
            "Authorization: Bearer " + "abc123def456ghi789",
            False,
            False,
            "bearer_auth",
        ),
        ("secret_kv", 'api_key = "' + "x" * 16 + '"', False, False, "secret_assignment"),
        (
            "serial_kv",
            'service_tag: "' + "B7" + "K9" + "X2" + 'M"',
            False,
            False,
            "labeled_serial_or_tag",
        ),
        (
            "dell_adj",
            "Dell server " + "7X" + "4M" + "9B" + "2 online",
            False,
            False,
            "dell_service_tag",
        ),
        (
            "tag_bare",
            "host " + "C9" + "T4" + "L2" + "R ready",
            False,
            False,
            "dell_service_tag_candidate",
        ),
        (
            "html_url",
            '<script src="' + "ht" + "tps://cdn.invalid/app.js" + '"></script>',
            True,
            False,
            "external_http_url",
        ),
        (
            "html_proto_rel",
            '<link href="//cdn.invalid/a.css" rel="stylesheet">',
            True,
            False,
            "external_protocol_relative_url",
        ),
        (
            "svg_url",
            '<svg xmlns="http://www.w3.org/2000/svg"><a href="'
            + "ht"
            + 'tps://example.invalid">x</a></svg>',
            False,
            True,
            "external_http_url",
        ),
        (
            "svg_css_url",
            '<svg xmlns="http://www.w3.org/2000/svg"><style>g{fill:url('
            + "ht"
            + "tps://example.invalid/a)}</style></svg>",
            False,
            True,
            "external_http_url",
        ),
        (
            "svg_onload",
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10" onload="x()"/>',
            False,
            True,
            "svg_event_handler",
        ),
        (
            "svg_onclick",
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10">'
            '<rect onclick="x()"/></svg>',
            False,
            True,
            "svg_event_handler",
        ),
        (
            "svg_onerror",
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10">'
            '<image onerror="x()"/></svg>',
            False,
            True,
            "svg_event_handler",
        ),
        (
            "svg_js_uri",
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><a href="'
            + "java"
            + 'script:x()">a</a></svg>',
            False,
            True,
            "svg_forbidden_uri",
        ),
        (
            "svg_data_uri",
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><image href="'
            + "da"
            + 'ta:image/svg+xml,x"/></svg>',
            False,
            True,
            "svg_forbidden_uri",
        ),
        (
            "svg_css_data_uri",
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><style>g{fill:url('
            + "da"
            + "ta:image/png;base64,AAAA)}</style></svg>",
            False,
            True,
            "svg_forbidden_uri",
        ),
    ],
)
def test_opsec_gate_detects_every_violation_class(
    name: str,
    sample: str,
    is_html: bool,
    is_svg: bool,
    expected_code: str,
) -> None:
    findings = GATE.scan_text(sample, rel_path=name, is_html=is_html, is_svg=is_svg)
    codes = {f.code for f in findings}
    assert expected_code in codes, f"{name}: expected {expected_code}, got {codes}"


@pytest.mark.parametrize(
    ("filename", "content", "expected_code"),
    [
        (".env", "TOKEN=" + "h" + "f_" + "E" * 34 + "\n", "token_huggingface"),
        (".env.staging", "KEY=" + "AI" + "za" + "Sy" + "F" * 33 + "\n", "token_google_api"),
        ("app.env", "PAT=" + "github_" + "pat_" + "G" * 24 + "\n", "token_github"),
        ("deploy.sh", "cd /" + "home" + "/alice/work\n", "user_home_path"),
        ("cert.pem", "-----BEGIN " + "PRIVATE KEY-----\n", "private_key"),
        ("priv.key", "-----BEGIN RSA " + "PRIVATE KEY-----\n", "private_key"),
        ("config.xml", "<cfg host='" + "fe" + "80::1'/>\n", "private_ipv6"),
        ("export.csv", "user,email\na," + "bob" + "@" + "example" + ".org\n", "email_address"),
        (
            "export.tsv",
            "node\t" + ":".join(["11", "22", "33", "44", "55", "66"]) + "\n",
            "mac_address",
        ),
        ("LICENSE", "host " + ".".join(["192", "168", "1", "1"]) + "\n", "private_ipv4"),
        (".gitignore", "/" + "home" + "/alice/cache/\n", "user_home_path"),
        ("SHA256SUMS", "deadbeef  /" + "root" + "/file\n", "root_home_path"),
    ],
)
def test_opsec_gate_scans_expanded_extensions_and_extensionless_files(
    tmp_path: Path,
    filename: str,
    content: str,
    expected_code: str,
) -> None:
    (tmp_path / filename).write_text(content, encoding="utf-8")
    scanned, findings = GATE.scan_directory(tmp_path, strict=True)
    assert scanned == 1
    assert any(f.code == expected_code for f in findings), f"{filename}: got {findings}"


@pytest.mark.parametrize(
    "cache_dir",
    ["__pycache__", ".pytest_cache", ".ruff_cache", ".mypy_cache"],
)
def test_opsec_gate_strict_rejects_residual_cache_dirs(tmp_path: Path, cache_dir: str) -> None:
    (tmp_path / "README.md").write_text("# Clean\n", encoding="utf-8")
    (tmp_path / cache_dir).mkdir()
    _, strict_findings = GATE.scan_directory(tmp_path, strict=True)
    assert any(f.code == "residual_cache_dir" for f in strict_findings)
    _, non_strict_findings = GATE.scan_directory(tmp_path, strict=False)
    assert non_strict_findings == []


def test_opsec_gate_negative_controls_and_link_checks(tmp_path: Path) -> None:
    clean_text = (
        "Contracts follow RFC8259, RFC8785, NPU3720, SHA-256, "
        "Dell PowerEdge python3 tooling, RFC 5737 192.0.2.1, "
        "RFC 3849 2001:db8:fe80::1, and IEC binary MiB / 1024 conversion."
    )
    assert GATE.scan_text(clean_text, rel_path="clean.md") == []

    # Noreply email option requires exact @users.noreply.github.com domain
    valid_noreply = "author=" + "12345+labs" + "@" + "users.noreply.github.com"
    spoof_noreply = "author=" + "labs" + "@" + "sub.users.noreply.github.com"
    assert GATE.scan_text(valid_noreply, rel_path="a.txt", allow_noreply_email=True) == []
    assert any(
        f.code == "email_address"
        for f in GATE.scan_text(spoof_noreply, rel_path="b.txt", allow_noreply_email=True)
    )

    # Broken markdown link
    (tmp_path / "doc.md").write_text("[missing](does_not_exist.md)\n", encoding="utf-8")
    _, md_findings = GATE.scan_directory(tmp_path, strict=True)
    assert any(f.code == "broken_relative_link" for f in md_findings)

    # Escaping markdown link
    (tmp_path / "doc.md").write_text("[escape](../outside.md)\n", encoding="utf-8")
    _, esc_findings = GATE.scan_directory(tmp_path, strict=True)
    assert any(f.code == "broken_relative_link" for f in esc_findings)

    # Broken HTML link
    (tmp_path / "doc.md").unlink()
    (tmp_path / "page.html").write_text('<a href="missing.html">x</a>', encoding="utf-8")
    _, html_findings = GATE.scan_directory(tmp_path, strict=True)
    assert any(f.code == "broken_relative_link" for f in html_findings)

    # Invalid SVG XML, missing viewBox, forbidden script, entity-encoded javascript: URI, DOCTYPE
    (tmp_path / "page.html").unlink()
    (tmp_path / "bad.svg").write_text("<svg><unclosed></svg>", encoding="utf-8")
    _, xml_findings = GATE.scan_directory(tmp_path, strict=True)
    assert any(f.code == "svg_invalid_xml" for f in xml_findings)

    (tmp_path / "bad.svg").write_text(
        '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
        encoding="utf-8",
    )
    _, script_findings = GATE.scan_directory(tmp_path, strict=True)
    codes = {f.code for f in script_findings}
    assert "svg_missing_viewbox" in codes
    assert "svg_forbidden_element" in codes

    (tmp_path / "bad.svg").write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10">'
        '<a href="&#106;avascript:alert(1)">x</a></svg>',
        encoding="utf-8",
    )
    _, ent_uri_findings = GATE.scan_directory(tmp_path, strict=True)
    assert any(f.code == "svg_forbidden_uri" for f in ent_uri_findings)

    (tmp_path / "bad.svg").write_text(
        '<!DOCTYPE svg [<!ENTITY x "boom">]><svg xmlns="http://www.w3.org/2000/svg"/>',
        encoding="utf-8",
    )
    _, ent_findings = GATE.scan_directory(tmp_path, strict=True)
    assert any(f.code == "svg_unsafe_xml_decl" for f in ent_findings)

    # Symlink rejection
    (tmp_path / "bad.svg").unlink()
    (tmp_path / "target.txt").write_text("ok", encoding="utf-8")
    (tmp_path / "link.txt").symlink_to(tmp_path / "target.txt")
    _, sym_findings = GATE.scan_directory(tmp_path, strict=True)
    assert any(f.code == "symlink_forbidden" for f in sym_findings)
