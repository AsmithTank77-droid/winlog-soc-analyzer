"""Self-contained HTML report generator. No external CSS/JS dependencies."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone


_SEV_COLOR = {
    "critical": "#ff4757",
    "high":     "#ff6b35",
    "medium":   "#ffa502",
    "low":      "#2ed573",
    "info":     "#5352ed",
    "unknown":  "#747d8c",
}

_SEV_ORDER = ["critical", "high", "medium", "low", "info"]


def _badge(severity: str) -> str:
    color = _SEV_COLOR.get(severity.lower(), _SEV_COLOR["unknown"])
    return (
        f'<span style="background:{color};color:#fff;padding:2px 8px;'
        f'border-radius:4px;font-size:0.78em;font-weight:700;'
        f'text-transform:uppercase;letter-spacing:0.05em;">'
        f"{severity}</span>"
    )


def _mitre_link(technique: str, name: str) -> str:
    if technique in ("N/A", "", None):
        return "N/A"
    base = technique.split(".")[0]
    url  = f"https://attack.mitre.org/techniques/{base}/"
    return (
        f'<a href="{url}" target="_blank" rel="noopener" '
        f'style="color:#7ecfff;text-decoration:none;">'
        f"{technique} — {name}</a>"
    )


def _css() -> str:
    return """
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
        background: #0d1117;
        color: #c9d1d9;
        font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
        font-size: 14px;
        line-height: 1.6;
    }
    a { color: #58a6ff; }
    .container { max-width: 1100px; margin: 0 auto; padding: 24px 20px; }

    /* Header */
    .report-header {
        background: linear-gradient(135deg, #161b22, #1f2937);
        border: 1px solid #30363d;
        border-radius: 8px;
        padding: 28px 32px;
        margin-bottom: 24px;
    }
    .report-header h1 {
        font-size: 1.6em;
        font-weight: 700;
        color: #f0f6fc;
        letter-spacing: 0.03em;
        margin-bottom: 8px;
    }
    .report-header .meta-grid {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
        gap: 8px 24px;
        margin-top: 14px;
    }
    .meta-item { color: #8b949e; font-size: 0.88em; }
    .meta-item span { color: #c9d1d9; font-weight: 500; }

    /* Cards */
    .card {
        background: #161b22;
        border: 1px solid #30363d;
        border-radius: 8px;
        padding: 20px 24px;
        margin-bottom: 20px;
    }
    .card h2 {
        font-size: 1.05em;
        font-weight: 700;
        color: #f0f6fc;
        letter-spacing: 0.04em;
        text-transform: uppercase;
        margin-bottom: 16px;
        padding-bottom: 10px;
        border-bottom: 1px solid #21262d;
    }

    /* Summary grid */
    .summary-grid {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
        gap: 12px;
        margin-bottom: 20px;
    }
    .stat-box {
        background: #0d1117;
        border: 1px solid #30363d;
        border-radius: 6px;
        padding: 14px 16px;
        text-align: center;
    }
    .stat-box .stat-num {
        font-size: 1.8em;
        font-weight: 700;
        color: #f0f6fc;
        display: block;
    }
    .stat-box .stat-label {
        font-size: 0.78em;
        color: #8b949e;
        text-transform: uppercase;
        letter-spacing: 0.06em;
    }

    /* Tables */
    table {
        width: 100%;
        border-collapse: collapse;
        font-size: 0.9em;
    }
    th {
        background: #21262d;
        color: #8b949e;
        text-align: left;
        padding: 8px 12px;
        font-weight: 600;
        font-size: 0.82em;
        text-transform: uppercase;
        letter-spacing: 0.05em;
    }
    td {
        padding: 9px 12px;
        border-bottom: 1px solid #21262d;
        vertical-align: top;
        color: #c9d1d9;
    }
    tr:last-child td { border-bottom: none; }
    tr:hover td { background: #1c2128; }
    td.mono { font-family: 'Cascadia Code', 'Consolas', monospace; font-size: 0.87em; }

    /* Findings */
    .finding-block {
        border: 1px solid #30363d;
        border-radius: 6px;
        margin-bottom: 14px;
        overflow: hidden;
    }
    .finding-header {
        display: flex;
        align-items: center;
        gap: 12px;
        padding: 12px 16px;
        background: #1c2128;
    }
    .finding-rule-id {
        font-family: monospace;
        font-size: 0.82em;
        color: #8b949e;
        background: #0d1117;
        padding: 2px 7px;
        border-radius: 4px;
        border: 1px solid #30363d;
        white-space: nowrap;
    }
    .finding-title {
        font-weight: 600;
        color: #f0f6fc;
        flex: 1;
    }
    .finding-body {
        padding: 14px 16px;
        background: #161b22;
    }
    .finding-desc {
        color: #c9d1d9;
        margin-bottom: 12px;
        line-height: 1.55;
    }
    .finding-meta {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
        gap: 6px 20px;
        font-size: 0.87em;
    }
    .finding-meta-item { color: #8b949e; }
    .finding-meta-item span { color: #c9d1d9; }

    /* Severity bar */
    .sev-row { display: flex; align-items: center; gap: 10px; margin-bottom: 6px; }
    .sev-bar-bg { flex: 1; background: #21262d; border-radius: 4px; height: 7px; overflow: hidden; }
    .sev-bar-fill { height: 100%; border-radius: 4px; }
    .sev-count { min-width: 36px; text-align: right; color: #8b949e; font-size: 0.88em; }
    .sev-label { min-width: 68px; font-size: 0.82em; text-transform: uppercase; font-weight: 600; }

    /* Category pills */
    .cat-pill {
        display: inline-block;
        background: #21262d;
        border: 1px solid #30363d;
        border-radius: 12px;
        padding: 3px 10px;
        font-size: 0.8em;
        margin: 3px 4px 3px 0;
        color: #8b949e;
    }
    .cat-pill span { color: #c9d1d9; font-weight: 600; }

    /* No-findings notice */
    .empty-notice {
        color: #8b949e;
        font-style: italic;
        padding: 10px 0;
    }

    /* Footer */
    .report-footer {
        text-align: center;
        font-size: 0.8em;
        color: #484f58;
        margin-top: 32px;
        padding-top: 16px;
        border-top: 1px solid #21262d;
    }
    """


def generate_html(source: str, events: list[dict], findings: list[dict]) -> str:
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    total        = len(events)
    known        = sum(1 for e in events if e.get("known"))
    sev_counts   = Counter(e["severity"] for e in events if e.get("known"))
    cat_counts   = Counter(e["category"] for e in events if e.get("known"))
    find_counts  = Counter(f["severity"] for f in findings)
    max_sev      = max((sev_counts.get(s, 0) for s in _SEV_ORDER), default=1) or 1

    sev_index = {s: i for i, s in enumerate(_SEV_ORDER)}
    sorted_findings = sorted(
        findings,
        key=lambda f: (sev_index.get(f.get("severity", "info"), 99), f.get("first_seen_epoch", 0)),
    )

    # ------------------------------------------------------------------
    # Stat boxes
    # ------------------------------------------------------------------
    stats_html = ""
    for sev in _SEV_ORDER:
        c = sev_counts.get(sev, 0)
        if c:
            color = _SEV_COLOR.get(sev, "#747d8c")
            stats_html += (
                f'<div class="stat-box">'
                f'<span class="stat-num" style="color:{color};">{c:,}</span>'
                f'<span class="stat-label">{sev}</span>'
                f'</div>'
            )

    # ------------------------------------------------------------------
    # Severity bars
    # ------------------------------------------------------------------
    sev_bars_html = ""
    for sev in _SEV_ORDER:
        count = sev_counts.get(sev, 0)
        if not count:
            continue
        pct   = int(count / max_sev * 100)
        color = _SEV_COLOR.get(sev, "#747d8c")
        sev_bars_html += (
            f'<div class="sev-row">'
            f'<span class="sev-label" style="color:{color};">{sev}</span>'
            f'<div class="sev-bar-bg"><div class="sev-bar-fill" '
            f'style="width:{pct}%;background:{color};"></div></div>'
            f'<span class="sev-count">{count:,}</span>'
            f'</div>'
        )

    # ------------------------------------------------------------------
    # Category pills
    # ------------------------------------------------------------------
    cat_pills_html = ""
    for cat, count in cat_counts.most_common():
        cat_pills_html += (
            f'<div class="cat-pill">{cat} <span>{count:,}</span></div>'
        )

    # ------------------------------------------------------------------
    # Findings section
    # ------------------------------------------------------------------
    if sorted_findings:
        findings_inner = ""
        for f in sorted_findings:
            sev     = f.get("severity", "info")
            ctx     = f.get("context", {})
            ctx_str = "  |  ".join(f"{k}: {v}" for k, v in ctx.items() if v) if ctx else ""
            findings_inner += f"""
            <div class="finding-block">
              <div class="finding-header">
                {_badge(sev)}
                <span class="finding-rule-id">{f.get('rule_id', '?')}</span>
                <span class="finding-title">{f.get('title', 'Unknown Finding')}</span>
              </div>
              <div class="finding-body">
                <div class="finding-desc">{f.get('description', '')}</div>
                <div class="finding-meta">
                  <div class="finding-meta-item">MITRE: <span>{_mitre_link(f.get('mitre_technique','N/A'), f.get('mitre_name','N/A'))}</span></div>
                  <div class="finding-meta-item">First seen: <span class="mono">{f.get('first_seen', 'N/A')}</span></div>
                  <div class="finding-meta-item">Last seen: <span class="mono">{f.get('last_seen', 'N/A')}</span></div>
                  <div class="finding-meta-item">Contributing events: <span>{f.get('event_count', 1)}</span></div>
                  {f'<div class="finding-meta-item" style="grid-column:1/-1;">Context: <span>{ctx_str}</span></div>' if ctx_str else ''}
                </div>
              </div>
            </div>"""
    else:
        findings_inner = '<div class="empty-notice">No behavioral findings raised.</div>'

    # ------------------------------------------------------------------
    # Notable events table (Critical / High)
    # ------------------------------------------------------------------
    notable = [e for e in events if e.get("severity") in ("critical", "high")]
    if notable:
        rows = ""
        for e in notable:
            sev  = e.get("severity", "info")
            user = e.get("target_user") or e.get("subject_user") or "—"
            src  = e.get("source_ip") or "—"
            rows += (
                f"<tr>"
                f"<td>{_badge(sev)}</td>"
                f'<td class="mono">{e.get("timestamp","")}</td>'
                f"<td><strong>{e.get('event_id','')}</strong></td>"
                f"<td>{e.get('event_name','')}</td>"
                f'<td class="mono">{user}</td>'
                f'<td class="mono">{src}</td>'
                f"<td>{_mitre_link(e.get('mitre_technique','N/A'), e.get('mitre_name','N/A'))}</td>"
                f"</tr>"
            )
        notable_html = f"""
        <div class="card">
          <h2>Notable Events — Critical &amp; High</h2>
          <table>
            <thead><tr>
              <th>Severity</th><th>Timestamp</th><th>Event ID</th>
              <th>Name</th><th>User</th><th>Source IP</th><th>MITRE</th>
            </tr></thead>
            <tbody>{rows}</tbody>
          </table>
        </div>"""
    else:
        notable_html = ""

    # ------------------------------------------------------------------
    # Findings summary badge row in header
    # ------------------------------------------------------------------
    find_summary = ""
    for sev in _SEV_ORDER:
        c = find_counts.get(sev, 0)
        if c:
            find_summary += f"&nbsp;{_badge(sev)} {c}&nbsp;"

    # ------------------------------------------------------------------
    # Full HTML
    # ------------------------------------------------------------------
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1.0"/>
  <title>WinLog SOC Analyzer — Report</title>
  <style>{_css()}</style>
</head>
<body>
<div class="container">

  <!-- Report Header -->
  <div class="report-header">
    <h1>&#x1F6E1; WinLog SOC Analyzer — Triage Report</h1>
    <div class="meta-grid">
      <div class="meta-item">Source file: <span>{source}</span></div>
      <div class="meta-item">Generated: <span>{generated_at}</span></div>
      <div class="meta-item">Total events: <span>{total:,}</span></div>
      <div class="meta-item">Known Event IDs: <span>{known:,}</span></div>
      <div class="meta-item">Findings: <span>{len(findings)}</span>
        {"&nbsp;" + find_summary if findings else ""}</div>
    </div>
  </div>

  <!-- Event Summary -->
  <div class="card">
    <h2>Event Summary</h2>
    <div class="summary-grid">
      <div class="stat-box">
        <span class="stat-num" style="color:#f0f6fc;">{total:,}</span>
        <span class="stat-label">Total Events</span>
      </div>
      <div class="stat-box">
        <span class="stat-num" style="color:#f0f6fc;">{known:,}</span>
        <span class="stat-label">Known Event IDs</span>
      </div>
      <div class="stat-box">
        <span class="stat-num" style="color:#ff4757;">{len(findings)}</span>
        <span class="stat-label">Findings</span>
      </div>
      {stats_html}
    </div>
    <div style="margin-bottom:20px;">{sev_bars_html}</div>
    <div>{cat_pills_html}</div>
  </div>

  <!-- Behavioral Findings -->
  <div class="card">
    <h2>Behavioral Findings ({len(findings)})</h2>
    {findings_inner}
  </div>

  <!-- Notable Events -->
  {notable_html}

  <div class="report-footer">
    Generated by <strong>WinLog SOC Analyzer</strong> &mdash; {generated_at}
  </div>

</div>
</body>
</html>"""


def write_html(path: str, source: str, events: list[dict], findings: list[dict]) -> None:
    html = generate_html(source, events, findings)
    with open(path, "w", encoding="utf-8") as f:
        f.write(html)
