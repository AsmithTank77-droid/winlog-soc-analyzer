import argparse
import json
import sys
from collections import Counter

from log_parser import parse_evtx
from event_classifier import classify_events


def main():
    parser = argparse.ArgumentParser(
        prog="analyzer.py",
        description="WinLog SOC Analyzer — Windows Event Log Triage Pipeline",
    )
    parser.add_argument("logfile", help="Path to .evtx file")
    parser.add_argument("-o", "--output", help="Write JSON report to file")
    parser.add_argument("-q", "--quiet", action="store_true", help="Suppress terminal output")
    args = parser.parse_args()

    if not args.quiet:
        print(f"\n[*] WinLog SOC Analyzer")
        print(f"[*] Target: {args.logfile}\n")

    # Stage 1 — Parse
    if not args.quiet:
        print("[Stage 1] Parsing .evtx file...")
    try:
        events = parse_evtx(args.logfile)
    except (FileNotFoundError, ValueError) as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        sys.exit(1)

    if not args.quiet:
        print(f"          {len(events)} events ingested.\n")

    # Stage 2 — Classify
    if not args.quiet:
        print("[Stage 2] Classifying events...")
    classified = classify_events(events)

    known_count = sum(1 for e in classified if e["known"])
    if not args.quiet:
        print(f"          {known_count} known / {len(classified) - known_count} unknown Event IDs.\n")

    # Summary output
    if not args.quiet:
        _print_summary(classified)

    # JSON report
    report = _build_report(args.logfile, classified)
    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2)
        if not args.quiet:
            print(f"\n[*] Report written to {args.output}")

    return report


def _print_summary(events: list[dict]):
    severity_counts = Counter(e["severity"] for e in events if e["known"])
    category_counts = Counter(e["category"] for e in events if e["known"])

    severity_order = ["critical", "high", "medium", "low", "info"]
    labels = {"critical": "CRITICAL", "high": "HIGH    ", "medium": "MEDIUM  ", "low": "LOW     ", "info": "INFO    "}

    print("=" * 60)
    print("  EVENT SUMMARY")
    print("=" * 60)
    print(f"  Total Events  : {len(events)}")
    print()
    print("  By Severity:")
    for sev in severity_order:
        count = severity_counts.get(sev, 0)
        if count:
            print(f"    [{labels[sev]}]  {count}")
    print()
    print("  By Category:")
    for cat, count in category_counts.most_common():
        print(f"    {cat:<25} {count}")
    print("=" * 60)

    critical_high = [e for e in events if e["severity"] in ("critical", "high")]
    if critical_high:
        print("\n  NOTABLE EVENTS (Critical / High)\n")
        for e in critical_high:
            user = e["target_user"] or e["subject_user"] or "N/A"
            src = e["source_ip"] or "N/A"
            print(f"  [{e['severity'].upper():<8}] {e['timestamp']}  EventID {e['event_id']}")
            print(f"             {e['event_name']}")
            print(f"             User: {user}  |  Source IP: {src}")
            print(f"             MITRE: {e['mitre_technique']} — {e['mitre_name']}")
            print()


def _build_report(logfile: str, events: list[dict]) -> dict:
    return {
        "source": logfile,
        "total_events": len(events),
        "known_events": sum(1 for e in events if e["known"]),
        "severity_counts": dict(Counter(e["severity"] for e in events if e["known"])),
        "category_counts": dict(Counter(e["category"] for e in events if e["known"])),
        "events": events,
    }


if __name__ == "__main__":
    main()
