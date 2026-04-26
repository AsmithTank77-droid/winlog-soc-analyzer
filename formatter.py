from __future__ import annotations
from collections import Counter

# ---------------------------------------------------------------------------
# ANSI colour helpers
# ---------------------------------------------------------------------------
_C: dict[str, str] = {
    "critical": "\033[1;31m",   # bold red
    "high":     "\033[0;31m",   # red
    "medium":   "\033[0;33m",   # yellow
    "low":      "\033[0;32m",   # green
    "info":     "\033[0;34m",   # blue
    "reset":    "\033[0m",
    "bold":     "\033[1m",
    "dim":      "\033[2m",
    "white":    "\033[0;37m",
}

_SEV_ORDER   = ["critical", "high", "medium", "low", "info"]
_SEV_LABELS  = {
    "critical": "CRITICAL",
    "high":     "HIGH    ",
    "medium":   "MEDIUM  ",
    "low":      "LOW     ",
    "info":     "INFO    ",
}

W = 72   # report width


def _col(severity: str, text: str) -> str:
    return f"{_C.get(severity.lower(), '')}{text}{_C['reset']}"


def _divider(char: str = "─") -> str:
    return char * W


def _header(title: str) -> str:
    return f"{_C['bold']}{title}{_C['reset']}"


def _wrap(text: str, indent: int) -> str:
    words    = text.split()
    lines:   list[str] = []
    line:    list[str] = []
    line_len = 0
    avail    = W - indent

    for word in words:
        if line_len + len(word) + (1 if line else 0) > avail:
            lines.append(" ".join(line))
            line     = [word]
            line_len = len(word)
        else:
            line.append(word)
            line_len += len(word) + (1 if len(line) > 1 else 0)
    if line:
        lines.append(" ".join(line))

    pad = " " * indent
    return f"\n{pad}".join(lines)


# ---------------------------------------------------------------------------
# Section 1 — Event summary table
# ---------------------------------------------------------------------------
def _event_summary(events: list[dict], findings: list[dict]) -> None:
    severity_counts  = Counter(e["severity"] for e in events if e.get("known"))
    category_counts  = Counter(e["category"] for e in events if e.get("known"))
    finding_counts   = Counter(f["severity"] for f in findings)

    print(_divider("═"))
    print(_header("  EVENT SUMMARY"))
    print(_divider("═"))
    print(f"  Total Events   : {len(events):,}")
    print(f"  Known Event IDs: {sum(1 for e in events if e.get('known')):,}")
    print(f"  Findings Raised: {len(findings)}")
    print()

    print("  By Severity:")
    for sev in _SEV_ORDER:
        count = severity_counts.get(sev, 0)
        if count:
            label = _col(sev, f"[{_SEV_LABELS[sev]}]")
            print(f"    {label}  {count:,}")
    print()

    print("  By Category:")
    for cat, count in category_counts.most_common():
        print(f"    {cat:<28} {count:,}")

    if findings:
        print()
        print("  Findings by Severity:")
        for sev in _SEV_ORDER:
            count = finding_counts.get(sev, 0)
            if count:
                label = _col(sev, f"[{_SEV_LABELS[sev]}]")
                print(f"    {label}  {count}")

    print(_divider("═"))


# ---------------------------------------------------------------------------
# Section 2 — Notable individual events (Critical / High)
# ---------------------------------------------------------------------------
def _notable_events(events: list[dict]) -> None:
    critical_high = [e for e in events if e.get("severity") in ("critical", "high")]
    if not critical_high:
        return

    print()
    print(_divider("═"))
    print(_header("  NOTABLE EVENTS — CRITICAL & HIGH"))
    print(_divider("═"))

    for e in critical_high:
        sev   = e.get("severity", "info")
        label = _col(sev, f"[{_SEV_LABELS.get(sev, sev.upper()):<8}]")
        user  = e.get("target_user") or e.get("subject_user") or "N/A"
        src   = e.get("source_ip") or "N/A"
        proc  = e.get("process_name") or ""

        print()
        print(f"  {label}  {e.get('timestamp', 'N/A')}  "
              f"{_C['bold']}EventID {e.get('event_id')}{_C['reset']}")
        print(f"  {' ' * 12}  {e.get('event_name', 'Unknown')}")
        print(f"  {' ' * 12}  "
              f"{_C['dim']}User:{_C['reset']} {user}   "
              f"{_C['dim']}Source IP:{_C['reset']} {src}")
        if proc:
            print(f"  {' ' * 12}  {_C['dim']}Process:{_C['reset']} {proc}")
        print(f"  {' ' * 12}  "
              f"{_C['dim']}MITRE:{_C['reset']} "
              f"{e.get('mitre_technique', 'N/A')} — {e.get('mitre_name', 'N/A')}")
        if e.get("analyst_note"):
            wrapped = _wrap(e["analyst_note"], indent=16)
            print(f"  {' ' * 12}  {_C['dim']}Note:{_C['reset']}  {wrapped}")

    print()
    print(_divider("═"))


# ---------------------------------------------------------------------------
# Section 3 — Behavioral findings
# ---------------------------------------------------------------------------
def _behavioral_findings(findings: list[dict]) -> None:
    if not findings:
        print()
        print(_divider("═"))
        print(_header("  BEHAVIORAL FINDINGS"))
        print(_divider("═"))
        print(f"  {_C['dim']}No behavioral findings raised.{_C['reset']}")
        print(_divider("═"))
        return

    sev_index = {s: i for i, s in enumerate(_SEV_ORDER)}
    sorted_findings = sorted(
        findings,
        key=lambda f: (sev_index.get(f.get("severity", "info"), 99), f.get("first_seen_epoch", 0)),
    )

    print()
    print(_divider("═"))
    print(_header(f"  BEHAVIORAL FINDINGS  ({len(findings)} finding{'s' if len(findings) != 1 else ''})"))
    print(_divider("═"))

    for f in sorted_findings:
        sev   = f.get("severity", "info")
        label = _col(sev, f"[{_SEV_LABELS.get(sev, sev.upper()):<8}]")

        print()
        print(f"  {label}  [{f.get('rule_id', '?')}]  "
              f"{_C['bold']}{f.get('title', 'Unknown Finding')}{_C['reset']}")
        print(_divider())

        desc    = f.get("description", "")
        wrapped = _wrap(desc, indent=4)
        print(f"    {wrapped}")
        print()
        print(f"    {_C['dim']}MITRE    :{_C['reset']}  "
              f"{f.get('mitre_technique', 'N/A')} — {f.get('mitre_name', 'N/A')}")
        print(f"    {_C['dim']}First seen:{_C['reset']} {f.get('first_seen', 'N/A')}")

        if f.get("event_count", 1) > 1:
            print(f"    {_C['dim']}Events    :{_C['reset']}  {f['event_count']} contributing events")

        ctx = f.get("context", {})
        if ctx:
            ctx_parts = [f"{k}: {v}" for k, v in ctx.items() if v]
            if ctx_parts:
                ctx_str = _wrap("  |  ".join(ctx_parts), indent=16)
                print(f"    {_C['dim']}Context   :{_C['reset']}  {ctx_str}")

    print()
    print(_divider("═"))


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def format_output(events: list[dict], findings: list[dict]) -> None:
    """Print the full SOC terminal report."""
    _event_summary(events, findings)
    _notable_events(events)
    _behavioral_findings(findings)


def format_stage(stage: int, total: int, message: str) -> None:
    """Print a pipeline stage progress line."""
    print(f"[{stage}/{total}] {message}")


def format_header(source: str) -> None:
    print()
    print(_divider("═"))
    print(_header(f"  WINLOG SOC ANALYZER"))
    print(f"  Source : {source}")
    print(_divider("═"))
    print()
