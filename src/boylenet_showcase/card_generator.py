"""Zero-network Interactive Telemetry Summary Card generator and round-trip verifier.

Emits a single self-contained HTML5 document with:
  - Strict CSP (``default-src 'none'``) and ``external_references == 0``
  - Fail-closed OPSEC scanning (zero private hostnames, IPs, emails, serials, paths)
  - Interactive Turing SM75 E35 raw-vs-clock-adjusted explorer with caveat banners
  - Outrigger fork-and-validate round-trip stage tracker and provenance badges
  - Embedded canonical RFC 8785 JSON bundle verified on round-trip extraction

Never relies on ``assert`` for validation so enforcement holds under ``python3 -O``.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Final

from .canonical import (
    StrictJsonError,
    canonical_rfc8785_json,
    canonical_rfc8785_sha256,
    loads_strict_json,
    read_regular_file_bytes,
    verify_receipt_digest,
)
from .opsec import (
    ExternalRefFinding,
    OpsecFinding,
    scan_html_external_references,
    scan_json_opsec,
    scan_text_opsec,
)
from .validator import (
    E35_SCHEMA_VERSION,
    ECOSYSTEM_RECEIPT_SCHEMA,
    OUTRIGGER_SCHEMA,
    ValidationResult,
    validate_receipt,
)

CARD_BUNDLE_SCHEMA: Final[str] = "boylenet.showcase.telemetry_card_bundle.v1"
REQUIRED_CSP: Final[str] = (
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
    "img-src 'self' data:; base-uri 'none'; form-action 'none';"
)
BUNDLE_SCRIPT_ID: Final[str] = "boylenet-telemetry-bundle"
MAX_HTML_BYTES: Final[int] = 16 * 1024 * 1024

_BUNDLE_SCRIPT_RE: Final[re.Pattern[str]] = re.compile(
    r'<script\s+id="boylenet-telemetry-bundle"\s+type="application/json">\s*(.*?)\s*</script>',
    re.DOTALL,
)
_CSP_META_RE: Final[re.Pattern[str]] = re.compile(
    r'<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"\s*/?>',
    re.IGNORECASE,
)


class CardGenerationError(ValueError):
    """Raised when card rendering fails validation, OPSEC, or zero-external-ref checks."""


@dataclass(frozen=True, slots=True)
class CardVerificationReport:
    """Fail-closed verification report for an offline HTML telemetry summary card."""

    ok: bool
    external_references: int
    opsec_findings_count: int
    csp_valid: bool
    bundle_sha256: str
    html_sha256: str
    receipt_count: int
    contains_synthetic: bool
    receipt_results: tuple[ValidationResult, ...]
    errors: tuple[str, ...]
    external_ref_findings: tuple[ExternalRefFinding, ...]
    opsec_findings: tuple[OpsecFinding, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize report into a strict JSON-compatible dictionary."""
        return {
            "ok": self.ok,
            "external_references": self.external_references,
            "opsec_findings_count": self.opsec_findings_count,
            "csp_valid": self.csp_valid,
            "bundle_sha256": self.bundle_sha256,
            "html_sha256": self.html_sha256,
            "receipt_count": self.receipt_count,
            "contains_synthetic": self.contains_synthetic,
            "errors": list(self.errors),
            "external_ref_findings": [asdict(f) for f in self.external_ref_findings],
            "opsec_findings": [asdict(f) for f in self.opsec_findings],
            "receipt_results": [res.to_dict() for res in self.receipt_results],
        }


def _safe_embed_json(obj: Any) -> str:
    """Serialize JSON safely for inline ``<script type="application/json">`` embedding."""
    raw = json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False)
    return (
        raw.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _short_sha(digest: str) -> str:
    return digest[:12] if len(digest) >= 12 else digest


def _render_e35_svg_bars(rows: list[dict[str, Any]]) -> str:
    """Render an inline zero-network HTML5 SVG comparing raw vs clock-adjusted speedups."""
    if not rows:
        return ""
    max_val = max(
        1.5,
        max(max(float(r["raw_speedup_x"]), float(r["clock_adj_speedup_x"])) for r in rows) * 1.15,
    )
    width = 760
    row_h = 54
    top_pad = 36
    bottom_pad = 28
    left_pad = 92
    right_pad = 110
    plot_w = width - left_pad - right_pad
    height = top_pad + len(rows) * row_h + bottom_pad

    def x_pos(val: float) -> float:
        return left_pad + (val / max_val) * plot_w

    parity_x = x_pos(1.0)
    parts: list[str] = [
        f'<svg viewBox="0 0 {width} {height}" role="img" '
        'aria-label="Raw versus clock-adjusted speedup comparison chart" '
        'class="chart-svg">',
        f'<rect x="{left_pad}" y="{top_pad - 8}" width="{plot_w}" '
        f'height="{len(rows) * row_h + 4}" rx="6" class="chart-bg"/>',
        f'<line x1="{parity_x:.1f}" y1="{top_pad - 12}" x2="{parity_x:.1f}" '
        f'y2="{height - bottom_pad + 4}" class="parity-line"/>',
        f'<text x="{parity_x:.1f}" y="{top_pad - 16}" text-anchor="middle" '
        'class="chart-axis-label">1.0x parity</text>',
        '<text x="92" y="18" class="chart-legend-raw">'
        "Raw Speedup (dashed border if boost-inflated)</text>",
        '<text x="450" y="18" class="chart-legend-clk">'
        "Clock-Adjusted Speedup (red if &lt; 1.0x)</text>",
    ]

    for idx, row in enumerate(rows):
        y0 = top_pad + idx * row_h
        m_val = int(row["M"])
        raw_x = float(row["raw_speedup_x"])
        clk_x = float(row["clock_adj_speedup_x"])
        conservative = bool(row["clock_conservative"])
        raw_w = max(2.0, (raw_x / max_val) * plot_w)
        clk_w = max(2.0, (clk_x / max_val) * plot_w)
        raw_cls = "bar-raw" if conservative else "bar-raw-inflated"
        clk_cls = "bar-clk-reg" if clk_x < 1.0 else "bar-clk"

        parts.append(
            f'<text x="{left_pad - 12}" y="{y0 + 26}" text-anchor="end" '
            f'class="chart-row-label">M = {m_val}</text>'
        )
        parts.append(
            f'<rect x="{left_pad}" y="{y0 + 6}" width="{raw_w:.1f}" height="15" '
            f'rx="3" class="{raw_cls}"/>'
        )
        parts.append(
            f'<text x="{left_pad + raw_w + 6:.1f}" y="{y0 + 18}" class="chart-val-label">'
            f"{raw_x:.2f}x raw</text>"
        )
        parts.append(
            f'<rect x="{left_pad}" y="{y0 + 25}" width="{clk_w:.1f}" height="15" '
            f'rx="3" class="{clk_cls}"/>'
        )
        parts.append(
            f'<text x="{left_pad + clk_w + 6:.1f}" y="{y0 + 37}" class="chart-val-label">'
            f"{clk_x:.2f}x clk-adj</text>"
        )

    parts.append("</svg>")
    return "\n".join(parts)


def _render_e35_section(
    idx: int,
    receipt: dict[str, Any],
    result: ValidationResult,
) -> str:
    summary = result.summary
    hw = receipt["hardware"]
    mc = receipt["model_config"]
    cc = hw["compute_capability"]
    full_rows: list[dict[str, Any]] = summary["full_layer_rows"]
    attn_rows: list[dict[str, Any]] = summary["attn_rows"]
    m_values = sorted({int(r["M"]) for r in full_rows} | {int(r["M"]) for r in attn_rows})

    provenance_badge = (
        '<span class="badge warn">SYNTHETIC FIXTURE (NOT LIVE SILICON)</span>'
        if result.synthetic or receipt.get("simulation_only")
        else '<span class="badge ok">MEASURED SILICON RECEIPT</span>'
    )
    clock_badge = (
        '<span class="badge warn">NON-CONSERVATIVE BOOST ROW DETECTED</span>'
        if summary["any_non_conservative_clock"]
        else '<span class="badge ok">ALL ROWS CLOCK-CONSERVATIVE</span>'
    )
    reg_badge = (
        '<span class="badge bad">REGRESSION ROW (&lt; 1.0x) DISCLOSED</span>'
        if summary["any_clock_adjusted_regression"]
        else '<span class="badge ok">NO CLOCK-ADJ REGRESSIONS</span>'
    )

    m_buttons = [
        f'<button type="button" class="pill active" data-e35-card="{idx}" '
        'data-m-filter="all">All M</button>'
    ]
    for m_val in m_values:
        m_buttons.append(
            f'<button type="button" class="pill" data-e35-card="{idx}" '
            f'data-m-filter="{m_val}">M={m_val}</button>'
        )

    full_trs: list[str] = []
    for row in receipt["full_layer_results"]:
        m_val = int(row["M_draft_tokens"])
        raw_x = float(row["raw_speedup_x"])
        clk_x = float(row["clock_adj_speedup_x"])
        e_clk = float(row["eager_sm_mhz_avg"])
        u_clk = float(row["unified_sm_mhz_avg"])
        conservative = bool(row["clock_conservative"])
        clk_tag = (
            '<span class="badge ok">conservative</span>'
            if conservative
            else '<span class="badge warn">boost-inflated</span>'
        )
        speed_cls = "num-bad" if clk_x < 1.0 else "num-ok"
        full_trs.append(
            f'<tr data-e35-row="{idx}" data-table="full" data-m="{m_val}">'
            f"<td><strong>{m_val}</strong></td>"
            f"<td><code>{_esc(row['active_linear_kernel'])}</code><br/>"
            f"<small><code>{_esc(row['active_attn_kernel'])}</code></small></td>"
            f'<td class="num">{float(row["eager_layer_ms"]):.4f}</td>'
            f'<td class="num">{float(row["unified_layer_ms"]):.4f}</td>'
            f'<td class="num col-raw">{raw_x:.4f}x</td>'
            f'<td class="num col-clk {speed_cls}"><strong>{clk_x:.4f}x</strong></td>'
            f'<td class="num">{e_clk:.1f} / {u_clk:.1f}</td>'
            f"<td>{clk_tag}</td>"
            f'<td class="num">{float(row["unified_32L_tok_s"]):.2f}</td>'
            f'<td class="num">{float(row["energy_delta_pct"]):+.2f}%</td>'
            "</tr>"
        )

    attn_trs: list[str] = []
    for row in receipt["attn_only_ablation"]:
        m_val = int(row["M_draft_tokens"])
        raw_x = float(row["raw_speedup_x"])
        clk_x = float(row["clock_adj_speedup_x"])
        s_clk = float(row["sdpa_sm_mhz"])
        o_clk = float(row["ours_sm_mhz"])
        conservative = o_clk <= s_clk + 5.0
        clk_tag = (
            '<span class="badge ok">conservative</span>'
            if conservative
            else '<span class="badge warn">boost-inflated</span>'
        )
        speed_cls = "num-bad" if clk_x < 1.0 else "num-ok"
        attn_trs.append(
            f'<tr data-e35-row="{idx}" data-table="attn" data-m="{m_val}">'
            f"<td><strong>{m_val}</strong></td>"
            f"<td><code>{_esc(row['attn_kernel'])}</code></td>"
            f'<td class="num">{float(row["sdpa_fp16_ms"]):.4f}</td>'
            f'<td class="num">{float(row["ours_int8kv_ms"]):.4f}</td>'
            f'<td class="num col-raw">{raw_x:.4f}x</td>'
            f'<td class="num col-clk {speed_cls}"><strong>{clk_x:.4f}x</strong></td>'
            f'<td class="num">{s_clk:.1f} / {o_clk:.1f}</td>'
            f"<td>{clk_tag}</td>"
            f'<td class="num">{float(row["eff_kv_bw_gb_s"]):.2f} GB/s</td>'
            "</tr>"
        )

    pc_items = "".join(
        f"<li><code>{_esc(k)}</code>: <strong>{float(v):.6f}</strong></li>"
        for k, v in sorted(receipt["positive_controls"].items())
    )
    explicit_caveat_items = "".join(
        f"<li>{_esc(text)}</li>" for text in summary["explicit_caveats"]
    )
    audit_caveat_items = "".join(
        f'<li><span class="badge warn">{_esc(c.code)}</span> {_esc(c.message)}</li>'
        for c in result.caveats
    )

    svg_chart = _render_e35_svg_bars(full_rows)

    return f"""
    <section class="card e35-card" data-e35-section="{idx}">
      <div class="card-head">
        <div>
          <p class="eyebrow">
            Hardware Benchmark Receipt &middot; <code>{_esc(E35_SCHEMA_VERSION)}</code>
          </p>
          <h2>{_esc(receipt["experiment_id"])}</h2>
          <p class="subline">
            GPU: <strong>{_esc(hw["gpu_name"])}</strong> (<code>sm_{cc[0]}{cc[1]}</code>) &middot;
            Arch: <code>{_esc(mc["arch"])}</code> (seq={int(mc["seq_len"])}) &middot;
            Digest: <code>{_esc(_short_sha(result.digest_sha256))}</code>
          </p>
        </div>
        <div class="badge-row">
          {provenance_badge}
          {clock_badge}
          {reg_badge}
          <span class="badge blue">watt_credit=0.0 W</span>
        </div>
      </div>

      <div class="controls-bar">
        <div class="btn-group" role="group" aria-label="Speedup metric focus">
          <button type="button" class="pill active" id="e35-{idx}-mode-both"
            data-e35-mode="{idx}" data-mode="both">Raw + Clock-Adjusted</button>
          <button type="button" class="pill" id="e35-{idx}-mode-clk"
            data-e35-mode="{idx}" data-mode="clk">Clock-Adjusted Primary</button>
          <button type="button" class="pill" id="e35-{idx}-mode-raw"
            data-e35-mode="{idx}" data-mode="raw">Raw Only</button>
        </div>
        <div class="btn-group" role="group" aria-label="Table scope">
          <button type="button" class="pill active" id="e35-{idx}-table-full"
            data-e35-table="{idx}" data-table="full">Full 32K Layer</button>
          <button type="button" class="pill" id="e35-{idx}-table-attn"
            data-e35-table="{idx}" data-table="attn">Attention-Only Ablation</button>
        </div>
        <div class="btn-group" role="group" aria-label="Draft batch filter">
          {"".join(m_buttons)}
        </div>
      </div>

      <div class="chart-wrap">
        {svg_chart}
      </div>

      <div class="table-wrap" id="e35-{idx}-wrap-full">
        <table>
          <thead>
            <tr>
              <th>M</th>
              <th>Active Kernels</th>
              <th class="num">Eager (ms)</th>
              <th class="num">Unified (ms)</th>
              <th class="num col-raw">Raw Speedup</th>
              <th class="num col-clk">Clock-Adj Speedup</th>
              <th class="num">SM MHz (E/U)</th>
              <th>Clock Guard</th>
              <th class="num">32L tok/s*</th>
              <th class="num">NVML mJ/tok &Delta;*</th>
            </tr>
          </thead>
          <tbody>
            {"".join(full_trs)}
          </tbody>
        </table>
      </div>

      <div class="table-wrap hidden" id="e35-{idx}-wrap-attn">
        <table>
          <thead>
            <tr>
              <th>M</th>
              <th>Attention Kernel</th>
              <th class="num">SDPA FP16 (ms)</th>
              <th class="num">INT8 KV (ms)</th>
              <th class="num col-raw">Raw Speedup</th>
              <th class="num col-clk">Clock-Adj Speedup</th>
              <th class="num">SM MHz (S/O)</th>
              <th>Clock Guard</th>
              <th class="num">Eff. KV BW</th>
            </tr>
          </thead>
          <tbody>
            {"".join(attn_trs)}
          </tbody>
        </table>
      </div>

      <div class="split-grid">
        <div class="panel-box caveat-box">
          <h3>Enforced Receipt Caveats</h3>
          <ul>{explicit_caveat_items}</ul>
          {
        f"<h4>Automated Audit Flags</h4><ul>{audit_caveat_items}</ul>" if audit_caveat_items else ""
    }
        </div>
        <div class="panel-box">
          <h3>Positive Controls &amp; Silicon Provenance</h3>
          <ul>{pc_items}</ul>
          <p class="muted-note">
            NVML board telemetry reports silicon board power only
            (<code>includes_wall_overhead=false</code>).
            32L throughput and energy are single-layer extrapolations.
          </p>
        </div>
      </div>
    </section>
    """


def _render_outrigger_section(
    idx: int,
    receipt: dict[str, Any],
    result: ValidationResult,
) -> str:
    verdict = str(receipt["verdict"])
    verdict_cls = "ok" if verdict == "PASS" else ("warn" if verdict == "COULD_NOT_LOOK" else "bad")
    insp = receipt.get("inspection")
    sandbox = receipt["sandbox"]
    tests = receipt["tests"]
    env_keys = receipt["env_keys"]

    changed_items = ""
    if isinstance(insp, dict):
        changed_items = "".join(
            f"<li><code>{_esc(p)}</code></li>" for p in insp.get("changed_paths", [])
        )
    test_rows = "".join(
        "<tr>"
        f"<td><code>{_esc(' '.join(t['argv']))}</code></td>"
        f'<td class="num"><span class="badge {"ok" if int(t["exit_code"]) == 0 else "bad"}">'
        f"exit {int(t['exit_code'])}</span></td>"
        f'<td class="num">{float(t["elapsed_s"]):.3f} s</td>'
        f"<td>{_esc(t.get('summary', 'verified'))}</td>"
        "</tr>"
        for t in tests
    )
    env_badges = "".join(f'<span class="badge neutral">{_esc(k)}</span>' for k in env_keys)
    caveat_items = "".join(
        f"<li>{_esc(text)}</li>" for text in result.summary.get("explicit_caveats", [])
    )

    if isinstance(insp, dict):
        tree_sha = _short_sha(str(insp["tree_sha256"]))
        diff_sha = _short_sha(str(insp["diff_sha256"]))
        viol_n = len(insp.get("violations", []))
        insp_status = (
            "CLEAN (0 violations)" if insp.get("clean") else f"BLOCKED ({viol_n} violations)"
        )
    else:
        tree_sha = "n/a"
        diff_sha = "n/a"
        insp_status = (
            "COULD_NOT_LOOK (no inspection)"
            if verdict == "COULD_NOT_LOOK"
            else "MISSING (no inspection)"
        )

    synth_badge = (
        '<span class="badge warn">SYNTHETIC ROUND-TRIP FIXTURE</span>'
        if result.synthetic
        else '<span class="badge ok">VERIFIED RUN RECEIPT</span>'
    )

    return f"""
    <section class="card outrigger-card" data-outrigger-section="{idx}">
      <div class="card-head">
        <div>
          <p class="eyebrow">
            Outrigger Fork-and-Validate Round-Trip &middot; <code>{_esc(OUTRIGGER_SCHEMA)}</code>
          </p>
          <h2>{_esc(receipt["task_id"])} &mdash; <code>{_esc(receipt["repo"])}</code></h2>
          <p class="subline">
            Source: <code>{_esc(receipt["source"])}</code> &middot;
            Lease Epoch: <strong>{int(receipt["lease_epoch"])}</strong> &middot;
            Seal: <code>{_esc(_short_sha(result.digest_sha256))}</code>
          </p>
        </div>
        <div class="badge-row">
          <span class="badge {verdict_cls}">VERDICT: {_esc(verdict)}</span>
          {synth_badge}
          <span class="badge ok">external_references = 0</span>
          <span class="badge ok">OPSEC: 0 leaks</span>
        </div>
      </div>

      <div class="pipeline-grid">
        <div class="stage-box">
          <span class="stage-num">Stage 1 &middot; Fork &amp; Pin</span>
          <strong>Base &rarr; Candidate</strong>
          <p>
            <code>{_esc(_short_sha(str(receipt["pinned_base_sha"])))}</code> &rarr;
            <code>{_esc(_short_sha(str(receipt["candidate_sha"])))}</code>
          </p>
        </div>
        <div class="stage-box">
          <span class="stage-num">Stage 2 &middot; Diff-First Gate</span>
          <strong>{_esc(insp_status)}</strong>
          <p>Tree: <code>{_esc(tree_sha)}</code> &middot; Diff: <code>{_esc(diff_sha)}</code></p>
        </div>
        <div class="stage-box">
          <span class="stage-num">Stage 3 &middot; Isolated Sandbox</span>
          <strong>{_esc(sandbox["mode"])} / {_esc(sandbox["network"])}</strong>
          <p>{len(tests)} acceptance run(s) &middot; {len(env_keys)} stripped env key(s)</p>
        </div>
        <div class="stage-box">
          <span class="stage-num">Stage 4 &middot; Canonical Seal</span>
          <strong>RFC 8785 SHA-256</strong>
          <p>
            CPU: {float(receipt["validator_cpu_s"]):.2f}s &middot;
            Saved: {float(receipt["estimated_local_cpu_s_saved"]):.2f}s
            ({_esc(receipt["savings_basis"])})
          </p>
        </div>
      </div>

      <div class="controls-bar">
        <div class="btn-group" role="group" aria-label="Outrigger detail tabs">
          <button type="button" class="pill active" data-out-tab="{idx}"
            data-panel="tests">Acceptance Tests ({len(tests)})</button>
          <button type="button" class="pill" data-out-tab="{idx}"
            data-panel="paths">Changed Paths ({result.summary["changed_paths_count"]})</button>
          <button type="button" class="pill" data-out-tab="{idx}"
            data-panel="sandbox">Sandbox &amp; Provenance</button>
        </div>
      </div>

      <div class="table-wrap" id="out-{idx}-panel-tests">
        <table>
          <thead>
            <tr>
              <th>Command</th>
              <th class="num">Result</th>
              <th class="num">Elapsed</th>
              <th>Summary</th>
            </tr>
          </thead>
          <tbody>
            {test_rows}
          </tbody>
        </table>
      </div>

      <div class="panel-box hidden" id="out-{idx}-panel-paths">
        <h3>Changed Paths Inspected Before Checkout</h3>
        <ul>{changed_items or "<li>None</li>"}</ul>
      </div>

      <div class="panel-box hidden" id="out-{idx}-panel-sandbox">
        <h3>Stripped Sandbox Environment &amp; Provenance</h3>
        <div class="badge-row">{env_badges or '<span class="badge neutral">empty env</span>'}</div>
        <p class="muted-note">
          Acceptance tests SHA-256: <code>{_esc(receipt["acceptance_tests_sha256"])}</code><br/>
          Reason: {_esc(receipt["reason"])}
        </p>
        {f"<h4>Explicit Caveats</h4><ul>{caveat_items}</ul>" if caveat_items else ""}
      </div>
    </section>
    """


def _render_ecosystem_section(
    idx: int,
    receipt: dict[str, Any],
    result: ValidationResult,
) -> str:
    metrics_rows = "".join(
        f"<tr><td><code>{_esc(k)}</code></td><td><code>{_esc(v)}</code></td></tr>"
        for k, v in sorted(receipt["metrics"].items())
    )
    prov_rows = "".join(
        "<tr>"
        f"<td><code>{_esc(p['meter_source'])}</code></td>"
        f"<td><code>{_esc(p['provenance_class'])}</code></td>"
        f"<td><code>{str(bool(p['includes_wall_overhead'])).lower()}</code></td>"
        f'<td class="num">{_esc(p.get("power_w"))}</td>'
        "</tr>"
        for p in receipt["power_provenance"]
    )
    eco_badge_cls = "warn" if result.synthetic else "ok"
    eco_badge_lbl = "SYNTHETIC" if result.synthetic else "MEASURED"
    return f"""
    <section class="card eco-card" data-eco-section="{idx}">
      <div class="card-head">
        <div>
          <p class="eyebrow">
            Ecosystem Normalized Receipt &middot; <code>{_esc(ECOSYSTEM_RECEIPT_SCHEMA)}</code>
          </p>
          <h2>{_esc(receipt["receipt_id"])}</h2>
          <p class="subline">
            Producer: <code>{_esc(receipt["producer"])}</code> &middot;
            Mode: <code>{_esc(receipt["execution_mode"])}</code> &middot;
            Digest: <code>{_esc(_short_sha(result.digest_sha256))}</code>
          </p>
        </div>
        <div class="badge-row">
          <span class="badge {eco_badge_cls}">{eco_badge_lbl}</span>
          <span class="badge blue">status={_esc(receipt["status"])}</span>
        </div>
      </div>
      <div class="split-grid">
        <div class="table-wrap">
          <table>
            <thead><tr><th>Metric</th><th>Value</th></tr></thead>
            <tbody>{metrics_rows}</tbody>
          </table>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Meter</th>
                <th>Class</th>
                <th>Wall Overhead</th>
                <th class="num">Power W</th>
              </tr>
            </thead>
            <tbody>{prov_rows or '<tr><td colspan="4">No power meters recorded</td></tr>'}</tbody>
          </table>
        </div>
      </div>
      <p class="muted-note">{_esc(receipt["notes"])}</p>
    </section>
    """


def _build_summary_card_html(
    receipts: Sequence[dict[str, Any]],
    results: Sequence[ValidationResult],
    *,
    title: str,
) -> tuple[str, str]:
    """Deterministically build the canonical HTML5 summary card and bundle SHA-256."""
    contains_synthetic = any(res.synthetic for res in results)
    bundle_body: dict[str, Any] = {
        "schema_version": CARD_BUNDLE_SCHEMA,
        "title": title,
        "generated_mode": "offline_zero_network",
        "external_references": 0,
        "opsec_findings": 0,
        "contains_synthetic": contains_synthetic,
        "receipts": list(receipts),
        "verifications": [
            {
                "schema": res.schema,
                "receipt_id": res.receipt_id,
                "digest_field": res.digest_field,
                "digest_sha256": res.digest_sha256,
                "synthetic": res.synthetic,
                "caveat_count": len(res.caveats),
                "opsec_finding_count": len(res.opsec_findings),
            }
            for res in results
        ],
    }
    bundle_sha256 = canonical_rfc8785_sha256(bundle_body)
    bundle: dict[str, Any] = {**bundle_body, "bundle_sha256": bundle_sha256}

    sections: list[str] = []
    for idx, (receipt, res) in enumerate(zip(receipts, results, strict=True)):
        if res.schema == E35_SCHEMA_VERSION:
            sections.append(_render_e35_section(idx, receipt, res))
        elif res.schema == OUTRIGGER_SCHEMA:
            sections.append(_render_outrigger_section(idx, receipt, res))
        elif res.schema == ECOSYSTEM_RECEIPT_SCHEMA:
            sections.append(_render_ecosystem_section(idx, receipt, res))

    synth_banner = (
        '<div class="global-banner warn">'
        "<strong>Synthetic Fixture Disclosure:</strong> One or more receipts in this card are "
        "marked <code>synthetic: true</code> for offline schema and round-trip verification. "
        "Do not cite synthetic fixtures as live hardware measurements."
        "</div>"
        if contains_synthetic
        else ""
    )

    embedded_json = _safe_embed_json(bundle)
    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta http-equiv="Content-Security-Policy" content="{REQUIRED_CSP}" />
  <title>{_esc(title)}</title>
  <style>
    :root {{
      --bg: #f8fafc;
      --surface: #ffffff;
      --surface-alt: #f1f5f9;
      --border: #cbd5e1;
      --ink: #0f172a;
      --ink-sec: #334155;
      --muted: #64748b;
      --blue: #0284c7;
      --blue-bg: #e0f2fe;
      --green: #047857;
      --green-bg: #d1fae5;
      --warn: #b45309;
      --warn-bg: #fef3c7;
      --red: #b91c1c;
      --red-bg: #fee2e2;
      --code-bg: #0f172a;
      --code-ink: #e2e8f0;
      --sans: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Helvetica, Arial, sans-serif;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    }}
    @media (prefers-color-scheme: dark) {{
      :root:not([data-theme="light"]) {{
        --bg: #0b1120;
        --surface: #111827;
        --surface-alt: #0f172a;
        --border: #334155;
        --ink: #f1f5f9;
        --ink-sec: #cbd5e1;
        --muted: #94a3b8;
        --blue: #38bdf8;
        --blue-bg: #0c4a6e;
        --green: #34d399;
        --green-bg: #064e3b;
        --warn: #fbbf24;
        --warn-bg: #451a03;
        --red: #f87171;
        --red-bg: #450a0a;
        --code-bg: #020617;
        --code-ink: #e2e8f0;
      }}
    }}
    :root[data-theme="dark"] {{
      --bg: #0b1120;
      --surface: #111827;
      --surface-alt: #0f172a;
      --border: #334155;
      --ink: #f1f5f9;
      --ink-sec: #cbd5e1;
      --muted: #94a3b8;
      --blue: #38bdf8;
      --blue-bg: #0c4a6e;
      --green: #34d399;
      --green-bg: #064e3b;
      --warn: #fbbf24;
      --warn-bg: #451a03;
      --red: #f87171;
      --red-bg: #450a0a;
      --code-bg: #020617;
      --code-ink: #e2e8f0;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      background: var(--bg);
      color: var(--ink);
      font-family: var(--sans);
      line-height: 1.5;
    }}
    .shell {{ max-width: 1180px; margin: 0 auto; padding: 24px 20px 48px; }}
    header {{
      display: flex; flex-wrap: wrap; justify-content: space-between;
      align-items: center; gap: 14px; padding-bottom: 16px;
      border-bottom: 1px solid var(--border);
    }}
    h1 {{ margin: 0; font-size: 1.45rem; }}
    h2 {{ margin: 4px 0 6px; font-size: 1.15rem; }}
    h3 {{ margin: 0 0 8px; font-size: 0.96rem; }}
    h4 {{ margin: 12px 0 6px; font-size: 0.88rem; color: var(--muted); }}
    code {{ font-family: var(--mono); font-size: 0.86em; }}
    .eyebrow {{
      margin: 0; font-size: 0.8rem; color: var(--muted);
      text-transform: uppercase; letter-spacing: 0.04em;
    }}
    .subline {{ margin: 0; font-size: 0.88rem; color: var(--ink-sec); }}
    .muted-note {{ font-size: 0.84rem; color: var(--muted); margin: 10px 0 0; }}
    .badge-row {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }}
    .badge {{
      display: inline-block; padding: 3px 9px; border-radius: 999px;
      font-size: 0.76rem; font-weight: 600; font-family: var(--mono);
    }}
    .badge.ok {{ background: var(--green-bg); color: var(--green); }}
    .badge.warn {{ background: var(--warn-bg); color: var(--warn); }}
    .badge.bad {{ background: var(--red-bg); color: var(--red); }}
    .badge.blue {{ background: var(--blue-bg); color: var(--blue); }}
    .badge.neutral {{
      background: var(--surface-alt); color: var(--ink-sec); border: 1px solid var(--border);
    }}
    .global-banner {{
      margin: 16px 0; padding: 12px 14px; border-radius: 8px;
      border: 1px solid var(--warn); background: var(--warn-bg); color: var(--ink);
      font-size: 0.9rem;
    }}
    .card {{
      margin-top: 20px; padding: 18px; border-radius: 12px;
      background: var(--surface); border: 1px solid var(--border);
    }}
    .card-head {{
      display: flex; flex-wrap: wrap; justify-content: space-between;
      align-items: flex-start; gap: 12px; margin-bottom: 14px;
    }}
    .controls-bar {{
      display: flex; flex-wrap: wrap; gap: 10px; align-items: center;
      margin: 12px 0; padding: 10px; border-radius: 8px; background: var(--surface-alt);
    }}
    .btn-group {{ display: flex; flex-wrap: wrap; gap: 6px; }}
    button.pill {{
      border: 1px solid var(--border); background: var(--surface); color: var(--ink);
      padding: 5px 11px; border-radius: 999px; cursor: pointer;
      font-size: 0.82rem; font-weight: 600;
    }}
    button.pill.active {{ background: var(--blue); color: #ffffff; border-color: var(--blue); }}
    .table-wrap {{ overflow-x: auto; margin-top: 10px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.86rem; }}
    th, td {{ padding: 8px 10px; border-bottom: 1px solid var(--border); text-align: left; }}
    th {{ background: var(--surface-alt); font-weight: 700; white-space: nowrap; }}
    .num {{ text-align: right; font-variant-numeric: tabular-nums; font-family: var(--mono); }}
    .num-ok {{ color: var(--green); }}
    .num-bad {{ color: var(--red); }}
    .split-grid {{
      display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
      gap: 14px; margin-top: 14px;
    }}
    .panel-box {{
      padding: 12px 14px; border-radius: 8px;
      background: var(--surface-alt); border: 1px solid var(--border);
    }}
    .caveat-box {{ border-left: 4px solid var(--warn); }}
    .panel-box ul {{ margin: 6px 0 0; padding-left: 18px; font-size: 0.86rem; }}
    .panel-box li {{ margin-bottom: 5px; }}
    .pipeline-grid {{
      display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 10px; margin: 12px 0;
    }}
    .stage-box {{
      padding: 12px; border-radius: 8px;
      background: var(--surface-alt); border: 1px solid var(--border);
    }}
    .stage-num {{
      display: block; font-size: 0.74rem; text-transform: uppercase;
      color: var(--muted); font-weight: 700; margin-bottom: 4px;
    }}
    .stage-box p {{ margin: 6px 0 0; font-size: 0.82rem; color: var(--ink-sec); }}
    .chart-wrap {{ margin: 10px 0; overflow-x: auto; }}
    .chart-svg {{ width: 100%; max-width: 760px; height: auto; display: block; }}
    .chart-bg {{ fill: var(--surface-alt); stroke: var(--border); stroke-width: 1; }}
    .parity-line {{ stroke: var(--muted); stroke-width: 1.5; stroke-dasharray: 4 3; }}
    .bar-raw {{ fill: var(--blue); opacity: 0.85; }}
    .bar-raw-inflated {{
      fill: var(--warn); stroke: var(--red); stroke-width: 1.5; stroke-dasharray: 3 2;
    }}
    .bar-clk {{ fill: var(--green); }}
    .bar-clk-reg {{ fill: var(--red); }}
    .chart-row-label {{
      fill: var(--ink); font-size: 12px; font-weight: 700; font-family: var(--mono);
    }}
    .chart-val-label {{ fill: var(--ink-sec); font-size: 11px; font-family: var(--mono); }}
    .chart-axis-label {{ fill: var(--muted); font-size: 11px; font-family: var(--mono); }}
    .chart-legend-raw {{ fill: var(--blue); font-size: 11px; font-weight: 600; }}
    .chart-legend-clk {{ fill: var(--green); font-size: 11px; font-weight: 600; }}
    .hidden {{ display: none !important; }}
    .col-dim {{ opacity: 0.35; }}
    pre.bundle-pre {{
      background: var(--code-bg); color: var(--code-ink); padding: 14px;
      border-radius: 8px; overflow-x: auto; font-size: 0.8rem; max-height: 360px;
    }}
  </style>
</head>
<body>
  <div class="shell">
    <header>
      <div>
        <p class="eyebrow">Boylenet-Labs Offline Telemetry Summary Card</p>
        <h1>{_esc(title)}</h1>
        <p class="subline">
          Bundle SHA-256: <code>{_esc(bundle_sha256)}</code> &middot;
          Receipts: <strong>{len(receipts)}</strong>
        </p>
      </div>
      <div class="badge-row">
        <span class="badge ok">ZERO-NETWORK</span>
        <span class="badge ok">EXTERNAL REFS: 0</span>
        <span class="badge ok">OPSEC: 0 LEAKS</span>
        <button type="button" class="pill" id="theme-toggle">Toggle Theme</button>
      </div>
    </header>

    {synth_banner}

    <main>
      {"".join(sections)}

      <section class="card">
        <div class="card-head">
          <div>
            <p class="eyebrow">Round-Trip Embedded Canonical Bundle</p>
            <h2>Verifiable Payload Inspector</h2>
          </div>
          <button type="button" class="pill" id="toggle-raw-bundle">
            Show Canonical Bundle JSON
          </button>
        </div>
        <pre class="bundle-pre hidden" id="raw-bundle-view"></pre>
      </section>
    </main>
  </div>

  <script id="{BUNDLE_SCRIPT_ID}" type="application/json">
{embedded_json}
  </script>
  <script>
    (function () {{
      "use strict";
      const themeBtn = document.getElementById("theme-toggle");
      if (themeBtn) {{
        themeBtn.addEventListener("click", function () {{
          const root = document.documentElement;
          const current = root.getAttribute("data-theme");
          if (current === "dark") {{
            root.setAttribute("data-theme", "light");
          }} else {{
            root.setAttribute("data-theme", "dark");
          }}
        }});
      }}

      document.querySelectorAll("[data-e35-table]").forEach(function (btn) {{
        btn.addEventListener("click", function () {{
          const idx = btn.getAttribute("data-e35-table");
          const tbl = btn.getAttribute("data-table");
          document.querySelectorAll('[data-e35-table="' + idx + '"]').forEach(function (b) {{
            b.classList.toggle("active", b === btn);
          }});
          const fullEl = document.getElementById("e35-" + idx + "-wrap-full");
          const attnEl = document.getElementById("e35-" + idx + "-wrap-attn");
          if (fullEl && attnEl) {{
            fullEl.classList.toggle("hidden", tbl !== "full");
            attnEl.classList.toggle("hidden", tbl !== "attn");
          }}
        }});
      }});

      document.querySelectorAll("[data-e35-mode]").forEach(function (btn) {{
        btn.addEventListener("click", function () {{
          const idx = btn.getAttribute("data-e35-mode");
          const mode = btn.getAttribute("data-mode");
          document.querySelectorAll('[data-e35-mode="' + idx + '"]').forEach(function (b) {{
            b.classList.toggle("active", b === btn);
          }});
          const section = document.querySelector('[data-e35-section="' + idx + '"]');
          if (!section) return;
          section.querySelectorAll(".col-raw").forEach(function (el) {{
            el.classList.toggle("col-dim", mode === "clk");
          }});
          section.querySelectorAll(".col-clk").forEach(function (el) {{
            el.classList.toggle("col-dim", mode === "raw");
          }});
        }});
      }});

      document.querySelectorAll("[data-m-filter]").forEach(function (btn) {{
        btn.addEventListener("click", function () {{
          const idx = btn.getAttribute("data-e35-card");
          const targetM = btn.getAttribute("data-m-filter");
          document.querySelectorAll('[data-e35-card="' + idx + '"]').forEach(function (b) {{
            b.classList.toggle("active", b === btn);
          }});
          document.querySelectorAll('[data-e35-row="' + idx + '"]').forEach(function (row) {{
            const rowM = row.getAttribute("data-m");
            row.classList.toggle("hidden", targetM !== "all" && rowM !== targetM);
          }});
        }});
      }});

      document.querySelectorAll("[data-out-tab]").forEach(function (btn) {{
        btn.addEventListener("click", function () {{
          const idx = btn.getAttribute("data-out-tab");
          const panel = btn.getAttribute("data-panel");
          document.querySelectorAll('[data-out-tab="' + idx + '"]').forEach(function (b) {{
            b.classList.toggle("active", b === btn);
          }});
          ["tests", "paths", "sandbox"].forEach(function (name) {{
            const el = document.getElementById("out-" + idx + "-panel-" + name);
            if (el) el.classList.toggle("hidden", name !== panel);
          }});
        }});
      }});

      const toggleRaw = document.getElementById("toggle-raw-bundle");
      const rawView = document.getElementById("raw-bundle-view");
      const bundleScript = document.getElementById("{BUNDLE_SCRIPT_ID}");
      if (toggleRaw && rawView && bundleScript) {{
        toggleRaw.addEventListener("click", function () {{
          const showing = !rawView.classList.contains("hidden");
          if (showing) {{
            rawView.classList.add("hidden");
            toggleRaw.textContent = "Show Canonical Bundle JSON";
          }} else {{
            const parsed = JSON.parse(bundleScript.textContent || "{{}}");
            rawView.textContent = JSON.stringify(parsed, null, 2);
            rawView.classList.remove("hidden");
            toggleRaw.textContent = "Hide Canonical Bundle JSON";
          }}
        }});
      }}
    }})();
  </script>
</body>
</html>
"""
    return html_doc, bundle_sha256


def render_summary_card(
    receipts: Sequence[dict[str, Any]],
    *,
    title: str = "Boylenet-Labs Verified Telemetry Summary Card",
    require_caveats: bool = True,
) -> tuple[str, CardVerificationReport]:
    """Validate receipts, render a zero-network interactive HTML card, and verify round-trip.

    Raises ``CardGenerationError`` fail-closed if any receipt is invalid, contains
    OPSEC leaks, or produces non-zero external references.
    """
    if not receipts:
        raise CardGenerationError("At least one verified receipt is required to generate a card")
    if not isinstance(title, str) or not title.strip():
        raise CardGenerationError("Card title must be a non-empty string")

    results: list[ValidationResult] = []
    for idx, receipt in enumerate(receipts):
        res = validate_receipt(
            receipt,
            source_name=f"receipt[{idx}]",
            require_caveats=require_caveats,
        )
        if not res.ok:
            summary_errs = "; ".join(f"{e.code}({e.field}): {e.message}" for e in res.errors[:5])
            raise CardGenerationError(
                f"Refusing to render card from invalid receipt[{idx}] "
                f"({res.receipt_id}): {summary_errs}"
            )
        results.append(res)

    html_doc, _ = _build_summary_card_html(receipts, results, title=title)

    report = verify_summary_card(
        html_doc,
        expected_receipts=receipts,
        source_name="<generated-card>",
        require_caveats=require_caveats,
    )
    if not report.ok:
        raise CardGenerationError(
            "Generated summary card failed self-verification: " + "; ".join(report.errors)
        )
    return html_doc, report


def verify_summary_card(
    html_text: str,
    *,
    expected_receipts: Sequence[dict[str, Any]] | None = None,
    source_name: str = "<memory-card>",
    require_caveats: bool = True,
) -> CardVerificationReport:
    """Fail-closed round-trip verifier for a generated offline HTML summary card."""
    errors: list[str] = []
    html_sha256 = hashlib.sha256(html_text.encode("utf-8")).hexdigest()

    csp_matches = _CSP_META_RE.findall(html_text)
    csp_valid = len(csp_matches) == 1 and csp_matches[0].strip() == REQUIRED_CSP
    if not csp_valid:
        errors.append("missing or weakened strict zero-network Content-Security-Policy meta tag")

    ext_findings = tuple(scan_html_external_references(html_text))
    if ext_findings:
        errors.append(
            f"external_references must equal 0, found {len(ext_findings)}: "
            + ", ".join(f.code for f in ext_findings[:5])
        )

    html_opsec_findings = scan_text_opsec(html_text, rel_path=source_name, is_html=True)
    opsec_findings_list: list[OpsecFinding] = list(html_opsec_findings)
    if html_opsec_findings:
        errors.append(
            f"OPSEC gate failed with {len(html_opsec_findings)} finding(s): "
            + ", ".join(f.code for f in html_opsec_findings[:5])
        )

    matches = _BUNDLE_SCRIPT_RE.findall(html_text)
    bundle_sha256 = ""
    contains_synthetic = False
    receipt_results: list[ValidationResult] = []

    if len(matches) != 1:
        errors.append(
            f"expected exactly 1 embedded '{BUNDLE_SCRIPT_ID}' JSON script block, "
            f"found {len(matches)}"
        )
    else:
        try:
            bundle = loads_strict_json(matches[0])
        except StrictJsonError as exc:
            errors.append(f"embedded bundle JSON invalid: {exc}")
            bundle = None

        if not isinstance(bundle, dict):
            if bundle is not None:
                errors.append("embedded bundle root must be a JSON object")
        else:
            bundle_opsec_findings = scan_json_opsec(bundle, rel_path=f"{source_name}#bundle")
            if bundle_opsec_findings:
                opsec_findings_list.extend(bundle_opsec_findings)
                if not html_opsec_findings:
                    errors.append(
                        f"OPSEC gate failed on embedded bundle with "
                        f"{len(bundle_opsec_findings)} finding(s): "
                        + ", ".join(f.code for f in bundle_opsec_findings[:5])
                    )
            if bundle.get("schema_version") != CARD_BUNDLE_SCHEMA:
                errors.append(
                    f"unexpected card bundle schema_version: {bundle.get('schema_version')!r}"
                )
            if bundle.get("generated_mode") != "offline_zero_network":
                errors.append(
                    f"unexpected card bundle generated_mode: {bundle.get('generated_mode')!r}"
                )
            bundle_title = bundle.get("title")
            if not isinstance(bundle_title, str) or not bundle_title.strip():
                errors.append("embedded bundle title must be a non-empty string")
            if bundle.get("external_references") != 0 or isinstance(
                bundle.get("external_references"), bool
            ):
                errors.append("embedded bundle must declare external_references == 0")
            if bundle.get("opsec_findings") != 0 or isinstance(bundle.get("opsec_findings"), bool):
                errors.append("embedded bundle must declare opsec_findings == 0")

            digest_ok, expected_bundle_sha, recorded_bundle_sha = verify_receipt_digest(
                bundle, digest_field="bundle_sha256", allow_compact_compat=False
            )
            bundle_sha256 = recorded_bundle_sha if digest_ok else expected_bundle_sha
            if not digest_ok:
                errors.append(
                    f"bundle_sha256 mismatch: expected {expected_bundle_sha}, "
                    f"got {recorded_bundle_sha!r}"
                )

            embedded_receipts = bundle.get("receipts")
            if not isinstance(embedded_receipts, list) or not embedded_receipts:
                errors.append("embedded bundle receipts must be a non-empty JSON array")
            else:
                for idx, item in enumerate(embedded_receipts):
                    res = validate_receipt(
                        item,
                        source_name=f"{source_name}#receipt[{idx}]",
                        require_caveats=require_caveats,
                    )
                    receipt_results.append(res)
                    if not res.ok:
                        errors.append(
                            f"embedded receipt[{idx}] ({res.receipt_id}) failed validation: "
                            + ", ".join(e.code for e in res.errors[:5])
                        )

                contains_synthetic = any(r.synthetic for r in receipt_results)
                if bundle.get("contains_synthetic") is not contains_synthetic:
                    errors.append("bundle contains_synthetic flag contradicts embedded receipts")

                if expected_receipts is not None:
                    if len(embedded_receipts) != len(expected_receipts):
                        errors.append(
                            f"round-trip receipt count mismatch: "
                            f"expected {len(expected_receipts)}, got {len(embedded_receipts)}"
                        )
                    else:
                        for idx, (got_r, exp_r) in enumerate(
                            zip(embedded_receipts, expected_receipts, strict=True)
                        ):
                            if canonical_rfc8785_json(got_r) != canonical_rfc8785_json(exp_r):
                                errors.append(
                                    f"round-trip canonical payload mismatch at receipt[{idx}]"
                                )

                if (
                    receipt_results
                    and all(r.ok for r in receipt_results)
                    and isinstance(bundle_title, str)
                    and bundle_title.strip()
                ):
                    expected_html, expected_render_bundle_sha = _build_summary_card_html(
                        embedded_receipts,
                        receipt_results,
                        title=bundle_title,
                    )
                    if expected_render_bundle_sha != bundle_sha256:
                        errors.append(
                            "embedded bundle diverges from canonical deterministic bundle "
                            f"(expected {expected_render_bundle_sha}, got {bundle_sha256})"
                        )
                    if html_text != expected_html:
                        expected_html_sha = hashlib.sha256(
                            expected_html.encode("utf-8")
                        ).hexdigest()
                        errors.append(
                            "rendered HTML diverges from canonical deterministic output for the "
                            "embedded telemetry bundle (visible HTML/table/SVG tampering detected: "
                            f"expected html_sha256={expected_html_sha[:12]}, "
                            f"got {html_sha256[:12]})"
                        )

    opsec_findings = tuple(dict.fromkeys(opsec_findings_list))
    ok = (
        len(errors) == 0
        and csp_valid
        and len(ext_findings) == 0
        and len(opsec_findings) == 0
        and len(receipt_results) > 0
        and all(r.ok for r in receipt_results)
    )
    return CardVerificationReport(
        ok=ok,
        external_references=len(ext_findings),
        opsec_findings_count=len(opsec_findings),
        csp_valid=csp_valid,
        bundle_sha256=bundle_sha256,
        html_sha256=html_sha256,
        receipt_count=len(receipt_results),
        contains_synthetic=contains_synthetic,
        receipt_results=tuple(receipt_results),
        errors=tuple(errors),
        external_ref_findings=ext_findings,
        opsec_findings=opsec_findings,
    )


def verify_summary_card_file(
    path: Path,
    *,
    expected_receipts: Sequence[dict[str, Any]] | None = None,
    require_caveats: bool = True,
) -> CardVerificationReport:
    """Safely read an HTML summary card file (O_NOFOLLOW) and run round-trip verification."""
    try:
        raw_bytes = read_regular_file_bytes(path, max_bytes=MAX_HTML_BYTES)
        html_text = raw_bytes.decode("utf-8", errors="strict")
    except (StrictJsonError, UnicodeDecodeError) as exc:
        return CardVerificationReport(
            ok=False,
            external_references=0,
            opsec_findings_count=0,
            csp_valid=False,
            bundle_sha256="",
            html_sha256="",
            receipt_count=0,
            contains_synthetic=False,
            receipt_results=(),
            errors=(f"cannot read card file safely: {exc}",),
            external_ref_findings=(),
            opsec_findings=(),
        )
    return verify_summary_card(
        html_text,
        expected_receipts=expected_receipts,
        source_name=path.name,
        require_caveats=require_caveats,
    )
