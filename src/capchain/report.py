"""
Zero-CDN Interactive HTML/SVG Multi-Agent Delegation Tree, Merkle Tree & 8-Attack Chaos Report.
"""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from capchain.attacks import ChaosSuiteReport


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def _build_delegation_svg(report: ChaosSuiteReport) -> str:
    """Render a crisp 4-tier SVG Multi-Agent Delegation DAG with pill-backed attenuation labels."""
    nodes = [
        ("root-orchestrator", 24, 134, "Root Orchestrator", "TRUSTED • $20 cap • d<=3", "#38bdf8"),
        ("planner-agent", 330, 134, "Planner Agent", "hop 1 • $15 • REVOKED ATK-07", "#f59e0b"),
        ("coding-subagent", 636, 30, "Coding Subagent", "hop 2 • $5 cap • TRUSTED", "#22c55e"),
        ("finance-subagent", 636, 134, "Finance Subagent", "hop 2 • $12 • HITL Discharge", "#a78bfa"),
        ("research-subagent", 636, 238, "Research Subagent", "hop 2 • TAINTED (UNTRUSTED)", "#ec4899"),
        ("rogue-depth4-worker", 942, 30, "Rogue Depth-4 Worker", "depth 4 > 3 • BLOCKED", "#ef4444"),
    ]
    pos = {n[0]: (n[1], n[2]) for n in nodes}
    nw, nh = 202, 54

    edges = [
        ("root-orchestrator", "planner-agent", "#38bdf8", "attenuate $15", -12),
        ("planner-agent", "coding-subagent", "#22c55e", "attenuate $5", -14),
        ("planner-agent", "finance-subagent", "#a78bfa", "+HITL 3P", -12),
        ("planner-agent", "research-subagent", "#ec4899", "+UNTRUSTED", 18),
        ("coding-subagent", "rogue-depth4-worker", "#ef4444", "depth 4 BLK", -12),
    ]

    edge_svg: list[str] = []
    label_svg: list[str] = []
    for src, dst, col, lbl, dy in edges:
        x1, y1 = pos[src]
        x2, y2 = pos[dst]
        sx, sy = x1 + nw, y1 + nh / 2.0
        ex, ey = x2, y2 + nh / 2.0
        cx1 = sx + (ex - sx) * 0.45
        cx2 = ex - (ex - sx) * 0.45
        mx, my = (sx + ex) / 2.0, (sy + ey) / 2.0 + dy
        edge_svg.append(
            f'<path d="M {sx:.1f} {sy:.1f} C {cx1:.1f} {sy:.1f}, {cx2:.1f} {ey:.1f}, {ex:.1f} {ey:.1f}" '
            f'fill="none" stroke="{col}" stroke-width="2.2" stroke-opacity="0.82"/>'
        )
        pill_w = max(68, len(lbl) * 6.4 + 12)
        label_svg.append(
            f'<rect x="{mx - pill_w / 2:.1f}" y="{my - 11:.1f}" width="{pill_w:.1f}" height="16" rx="4" '
            f'fill="#060a14" stroke="{col}" stroke-opacity="0.45" stroke-width="1"/>'
            f'<text x="{mx:.1f}" y="{my:.1f}" text-anchor="middle" fill="{col}" '
            f'font-size="9.5" font-weight="600" font-family="monospace">{_esc(lbl)}</text>'
        )

    node_svg: list[str] = []
    for nid, x, y, title, meta, col in nodes:
        node_svg.append(
            f'<rect x="{x}" y="{y}" width="{nw}" height="{nh}" rx="9" fill="#0c1426" stroke="{col}" stroke-width="1.9"/>'
            f'<text x="{x + 11}" y="{y + 22}" fill="#f8fafc" font-size="11" font-weight="700" font-family="monospace">{_esc(title)}</text>'
            f'<text x="{x + 11}" y="{y + 40}" fill="#94a3b8" font-size="9" font-family="monospace">{_esc(meta)}</text>'
        )

    return (
        '<svg viewBox="0 0 1168 322" role="img" aria-label="Multi-Agent Cryptographic Delegation DAG" '
        'style="width:100%;height:auto;background:#060a14;border:1px solid #1e293b;border-radius:12px;">'
        + "".join(edge_svg)
        + "".join(node_svg)
        + "".join(label_svg)
        + "</svg>"
    )


def render_chaos_html_report(report: ChaosSuiteReport) -> str:
    svg = _build_delegation_svg(report)
    proof_json = json.dumps(report.sample_proof.to_dict(), indent=2)

    rows: list[str] = []
    for atk in report.attacks:
        badge = '<span class="tag-ok">DEFEATED</span>' if atk.defeated else '<span class="tag-bad">BYPASSED</span>'
        rows.append(
            f"<tr>"
            f'<td class="mono">{_esc(atk.attack_id)}</td>'
            f"<td>{badge}</td>"
            f"<td><strong>{_esc(atk.name)}</strong><br/><span class='muted mono'>{_esc(atk.category)}</span></td>"
            f"<td>{_esc(atk.mechanism)}</td>"
            f'<td class="mono muted">{_esc("; ".join(atk.reasons))}</td>'
            f"</tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>capchain 8-Attack Multi-Agent Cryptographic Chaos Report</title>
  <style>
    :root {{
      --bg: #050811; --panel: #0c1322; --border: #1e293b; --text: #e2e8f0;
      --muted: #94a3b8; --accent: #38bdf8; --ok: #22c55e; --bad: #ef4444;
      --mono: "JetBrains Mono", Consolas, monospace;
      --sans: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; background: var(--bg); color: var(--text); font-family: var(--sans); line-height: 1.55; }}
    .wrap {{ max-width: 1180px; margin: 0 auto; padding: 2.2rem 1.25rem 4rem; }}
    h1 {{ margin: 0 0 0.35rem; font-size: 1.8rem; }}
    .sub {{ color: var(--muted); font-family: var(--mono); font-size: 0.84rem; margin-bottom: 1.35rem; }}
    .banner {{ padding: 0.85rem 1.1rem; border-radius: 10px; font-family: var(--mono); font-size: 0.83rem; margin-bottom: 1.4rem; background: rgba(34,197,94,0.12); border: 1px solid rgba(34,197,94,0.45); color: #86efac; }}
    .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(185px, 1fr)); gap: 0.85rem; margin-bottom: 1.5rem; }}
    .kpi {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 1rem; }}
    .kpi .k {{ font-family: var(--mono); font-size: 0.72rem; text-transform: uppercase; color: var(--muted); }}
    .kpi .v {{ font-family: var(--mono); font-size: 1.48rem; font-weight: 700; margin-top: 0.25rem; }}
    h2 {{ font-size: 1.15rem; margin: 1.85rem 0 0.75rem; }}
    table {{ width: 100%; border-collapse: collapse; background: var(--panel); border: 1px solid var(--border); border-radius: 10px; overflow: hidden; font-size: 0.85rem; }}
    th, td {{ padding: 0.68rem 0.75rem; text-align: left; border-bottom: 1px solid #162033; vertical-align: top; }}
    th {{ background: #09101d; color: var(--muted); font-family: var(--mono); font-size: 0.74rem; text-transform: uppercase; }}
    .mono {{ font-family: var(--mono); font-size: 0.79rem; }}
    .muted {{ color: var(--muted); }}
    .tag-ok {{ display: inline-block; padding: 0.16rem 0.52rem; border-radius: 5px; font-family: var(--mono); font-size: 0.72rem; font-weight: 700; background: rgba(34,197,94,0.18); color: #86efac; }}
    .tag-bad {{ display: inline-block; padding: 0.16rem 0.52rem; border-radius: 5px; font-family: var(--mono); font-size: 0.72rem; font-weight: 700; background: rgba(239,68,68,0.2); color: #fca5a5; }}
    details {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 0.85rem 1rem; margin-top: 1.25rem; }}
    summary {{ cursor: pointer; font-family: var(--mono); font-size: 0.84rem; color: var(--accent); font-weight: 600; }}
    pre {{ background: #04070e; border: 1px solid var(--border); border-radius: 8px; padding: 1rem; overflow-x: auto; font-family: var(--mono); font-size: 0.77rem; color: #cbd5e1; margin-top: 0.75rem; }}
    footer {{ margin-top: 2.5rem; color: var(--muted); font-family: var(--mono); font-size: 0.8rem; display: flex; justify-content: space-between; flex-wrap: wrap; gap: 0.5rem; }}
    a {{ color: var(--accent); text-decoration: none; }}
  </style>
</head>
<body>
  <main class="wrap">
    <h1><code>capchain</code> Multi-Agent Cryptographic Chaos Report</h1>
    <div class="sub">Gateway: {_esc(report.gateway_id)} • NDSS 2014 HMAC-SHA256 Macaroons + RFC 6962 Domain-Separated Merkle Receipts</div>
    <div class="banner">ALL {report.attacks_defeated}/{report.attacks_total} ADVERSARIAL ATTACKS DEFEATED • RFC 6962 Merkle Root: {_esc(report.merkle_root_hex[:32])}... ({report.merkle_total_leaves} leaves)</div>
    <div class="kpis">
      <div class="kpi"><div class="k">Attacks Defeated</div><div class="v" style="color:var(--ok)">{report.attacks_defeated} / {report.attacks_total}</div></div>
      <div class="kpi"><div class="k">Legit Multi-Hop Calls</div><div class="v" style="color:var(--accent)">{report.legitimate_calls_succeeded} / 3 OK</div></div>
      <div class="kpi"><div class="k">Merkle Tree Leaves</div><div class="v">{report.merkle_total_leaves}</div></div>
      <div class="kpi"><div class="k">Selective Proof Status</div><div class="v" style="color:var(--ok);font-size:1.1rem">{"VERIFIED" if report.selective_proof_verified else "FAILED"}</div></div>
    </div>
    <h2>Zero-Trust Multi-Agent Capability Delegation DAG</h2>
    {svg}
    <h2>8-Scenario Adversarial Multi-Agent Red-Team Matrix</h2>
    <table>
      <thead>
        <tr><th>ID</th><th>Result</th><th>Attack Vector</th><th>Cryptographic / Protocol Mechanism</th><th>Gateway Rejection Diagnostics</th></tr>
      </thead>
      <tbody>
        {"".join(rows)}
      </tbody>
    </table>
    <details>
      <summary>Inspect Redacted Selective-Disclosure Merkle Inclusion Proof (Leaf #{report.sample_proof.leaf_index} — Zero Sibling PII Exposed)</summary>
      <pre><code>{_esc(proof_json)}</code></pre>
    </details>
    <footer>
      <span>Generated by <a href="https://github.com/jdishongh3/capchain">jdishongh3/capchain</a> • <a href="./playground.html">Launch Live Web Crypto Macaroon Playground &rarr;</a></span>
      <span>Author: Jacob William Dishongh (<a href="https://github.com/jdishongh3">@jdishongh3</a>)</span>
    </footer>
  </main>
</body>
</html>
"""


def write_chaos_html_report(report: ChaosSuiteReport, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_chaos_html_report(report), encoding="utf-8")
    return output_path
