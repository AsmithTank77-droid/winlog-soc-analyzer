import argparse
import json
import sys
from datetime import datetime, timezone

from log_parser import parse_evtx
from event_classifier import classify_events
from correlator import correlate
from formatter import format_output, format_stage, format_header
from reporter import write_html

__version__ = "1.0.0"


def run(logfile: str, output: str | None = None, html: str | None = None, quiet: bool = False) -> dict:
    _log = (lambda *a, **k: None) if quiet else print

    if not quiet:
        format_header(logfile)

    # ------------------------------------------------------------------
    # Stage 1 — Parse
    # ------------------------------------------------------------------
    if not quiet:
        format_stage(1, 6, "Parsing .evtx file...")
    try:
        events = parse_evtx(logfile)
    except (FileNotFoundError, ValueError) as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        sys.exit(1)
    _log(f"          {len(events):,} events ingested.\n")

    # ------------------------------------------------------------------
    # Stage 2 — Classify
    # ------------------------------------------------------------------
    if not quiet:
        format_stage(2, 6, "Classifying events...")
    classified  = classify_events(events)
    known_count = sum(1 for e in classified if e["known"])
    _log(f"          {known_count:,} known / {len(classified) - known_count:,} unknown Event IDs.\n")

    # ------------------------------------------------------------------
    # Stage 3 — Correlate
    # ------------------------------------------------------------------
    if not quiet:
        format_stage(3, 6, "Running behavioral correlation rules...")
    findings = correlate(classified)
    _log(f"          {len(findings)} finding(s) raised.\n")

    # ------------------------------------------------------------------
    # Stage 4 — Terminal report
    # ------------------------------------------------------------------
    if not quiet:
        format_stage(4, 6, "Generating terminal report...")
        print()
        format_output(classified, findings)
        print()

    # ------------------------------------------------------------------
    # Stage 5 — HTML report
    # ------------------------------------------------------------------
    if not quiet:
        format_stage(5, 6, "Generating HTML report...")
    if html:
        write_html(html, logfile, classified, findings)
        _log(f"          HTML report written to {html}\n")
    else:
        _log("          (--html not specified, skipping HTML report)\n")

    # ------------------------------------------------------------------
    # Stage 6 — JSON export
    # ------------------------------------------------------------------
    if not quiet:
        format_stage(6, 6, "Exporting JSON report...")
    report = _build_report(logfile, classified, findings)
    if output:
        with open(output, "w") as f:
            json.dump(report, f, indent=2)
        _log(f"          JSON report written to {output}\n")
    else:
        _log("          (--output not specified, skipping JSON export)\n")

    return report


def _build_report(logfile: str, events: list[dict], findings: list[dict]) -> dict:
    from collections import Counter
    return {
        "meta": {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "source_file":  logfile,
            "tool":         "winlog-soc-analyzer",
            "version":      __version__,
            "total_events": len(events),
            "known_events": sum(1 for e in events if e["known"]),
            "findings_count": len(findings),
        },
        "severity_counts":  dict(Counter(e["severity"] for e in events if e["known"])),
        "category_counts":  dict(Counter(e["category"] for e in events if e["known"])),
        "findings":         findings,
        "events":           events,
    }


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="winlog-soc-analyzer",
        description=(
            "Parse a Windows .evtx log file and produce a SOC-style triage report "
            "with per-event MITRE ATT&CK classification and behavioral correlation findings."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python3 analyzer.py Security.evtx\n"
            "  python3 analyzer.py Security.evtx --output report.json --html report.html\n"
            "  python3 analyzer.py Security.evtx --quiet --output report.json\n"
        ),
    )
    p.add_argument(
        "logfile",
        help="Path to the Windows Event Log file (.evtx)",
    )
    p.add_argument(
        "--output", "-o",
        metavar="FILE",
        default=None,
        help="Write JSON report to FILE",
    )
    p.add_argument(
        "--html", "-H",
        metavar="FILE",
        default=None,
        help="Write HTML report to FILE",
    )
    p.add_argument(
        "--quiet", "-q",
        action="store_true",
        help="Suppress terminal output — export files only",
    )
    p.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return p


if __name__ == "__main__":
    args = _build_parser().parse_args()
    run(args.logfile, output=args.output, html=args.html, quiet=args.quiet)
