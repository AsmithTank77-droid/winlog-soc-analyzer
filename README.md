# WinLog SOC Analyzer

A SOC-grade Windows Event Log analysis pipeline that transforms raw `.evtx` files into structured triage reports with per-event MITRE ATT&CK classification and behavioral correlation findings.

Point it at a Windows Event Log file. Get back a colour-coded terminal report, per-event intelligence with analyst notes, behavioral findings from correlation rules, a self-contained HTML report, and a SIEM-ready JSON export — all from a single command.

---

## Screenshots

![WinLog SOC Analyzer — Event Summary Dashboard](screenshot.png)
![WinLog SOC Analyzer — Behavioral Findings](screenshot2.png)
![WinLog SOC Analyzer — Notable Events Table](screenshot3.png)

---

## What it does

Most log viewers stop at "show me the events." This tool runs a six-stage analysis pipeline designed around how a SOC analyst actually triages an incident:

1. **Parse** — `.evtx` → structured event records with all key fields extracted
2. **Classify** — every known Event ID mapped to a security category, severity, MITRE ATT&CK technique, and analyst note
3. **Correlate** — nine behavioral detection rules fire across the full event timeline, raising findings for attack patterns that span multiple events
4. **Terminal Report** — colour-coded SOC output sorted by severity
5. **HTML Report** — self-contained dark-themed report ready to share with a team
6. **JSON Export** — full structured report with metadata, findings, and events — SIEM-ready

The output is framed for a SOC analyst doing triage, not a log viewer displaying raw data.

---

## Key features

**Per-event MITRE ATT&CK mapping**
Every known Event ID is mapped to a MITRE technique, tactic category, severity level, and a plain-English analyst note explaining what to look for in context.

**Behavioral correlation engine**
Nine detection rules run across the full event timeline to surface attack patterns — brute force sequences, lateral movement, persistence chains, privilege escalation, and defense evasion. A single suspicious event becomes a named, severity-rated finding with contributing event count and context.

**35+ Event ID knowledge base**
Coverage across authentication, execution, persistence, privilege escalation, credential access, lateral movement, defense evasion, and collection — including Kerberoasting indicators, PowerShell script block logging, WMI persistence subscriptions, RDP session tracking, and registry modifications.

**Self-contained HTML report**
No external CSS or JavaScript dependencies. Dark-themed, severity-badged, with MITRE technique links. Safe to open offline and share with teammates.

**JSON / SIEM-ready output**
The full report — metadata, findings, severity counts, category breakdown, and all classified events — is serialised to a structured JSON file ready for Splunk, Elasticsearch, or any SIEM.

**121 unit tests**
Correlation rules, knowledge base integrity, parser helpers, and classifier integration — all verified deterministically without requiring a real `.evtx` file.

---

## Six-stage pipeline

```
  Windows .evtx file
         │
         ▼
┌─────────────────┐
│  1. Parse       │  log_parser.py — .evtx → structured event dicts
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│  2. Classify    │  event_classifier.py — attach MITRE, severity, analyst notes
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│  3. Correlate   │  correlator.py — 9 behavioral rules → named findings
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│  4. Terminal    │  formatter.py — colour-coded SOC report
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│  5. HTML Report │  reporter.py — self-contained dark-themed HTML
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│  6. JSON Export │  analyzer.py — SIEM-ready structured JSON with metadata
└─────────────────┘
```

---

## Event ID coverage

| Category | Event IDs |
|---|---|
| Authentication | 4624, 4625, 4648, 4672, 4740, 4771, 4776 |
| Kerberos | 4768, 4769 |
| Remote Access | 4778, 4779 |
| Execution | 4688, 4104 |
| Persistence | 4697, 4698, 4702, 7045, 19, 20, 21 |
| Account Management | 4720, 4722, 4725, 4726, 4738 |
| Privilege Escalation | 4728, 4732, 4756 |
| Defense Evasion | 1100, 1102, 4616, 4657, 4670, 4719, 4946, 4947 |
| Collection | 4663 |

---

## Behavioral correlation rules

| Rule | Trigger | Severity |
|---|---|---|
| CORR-001 | ≥5 failed logons (4625) from same source IP within 60s | High |
| CORR-002 | Brute force cluster + successful logon (4624) from same IP within 120s | Critical |
| CORR-003 | Account created (4720) + group membership change (4732) within 5 min | Critical |
| CORR-004 | Explicit credential use (4648) + network logon (4624 Type 3) same user within 120s | High |
| CORR-005 | Remote/network logon (4624 Type 3/10) + special privileges (4672) within 30s | High |
| CORR-006 | Audit log cleared (1102) | Critical |
| CORR-007 | Audit policy changed (4719) | High |
| CORR-008 | New service installed (7045) | High |
| CORR-009 | Scheduled task created or modified (4698/4702) | High |

---

## Installation

Python 3.8 or later is required.

```bash
git clone https://github.com/AsmithTank77-droid/winlog-soc-analyzer.git
cd winlog-soc-analyzer
pip install -r requirements.txt
```

---

## Usage

```
usage: winlog-soc-analyzer [-h] [--output FILE] [--html FILE] [--quiet] [--version] logfile

Parse a Windows .evtx log file and produce a SOC-style triage report.

positional arguments:
  logfile               Path to the Windows Event Log file (.evtx)

options:
  -h, --help            show this help message and exit
  --output FILE, -o FILE
                        Write JSON report to FILE
  --html FILE, -H FILE
                        Write HTML report to FILE
  --quiet, -q           Suppress terminal output — export files only
  --version             show program's version number and exit

Examples:
  python3 analyzer.py Security.evtx
  python3 analyzer.py Security.evtx --output report.json --html report.html
  python3 analyzer.py Security.evtx --quiet --output report.json
```

---

## Sample terminal output

```
════════════════════════════════════════════════════════════════════════════
  WINLOG SOC ANALYZER
  Source : Security.evtx
════════════════════════════════════════════════════════════════════════════

[1/6] Parsing .evtx file...
          1,247 events ingested.

[2/6] Classifying events...
          892 known / 355 unknown Event IDs.

[3/6] Running behavioral correlation rules...
          3 finding(s) raised.

[4/6] Generating terminal report...

════════════════════════════════════════════════════════════════════════════
  EVENT SUMMARY
════════════════════════════════════════════════════════════════════════════
  Total Events   : 1,247
  Known Event IDs: 892
  Findings Raised: 3

  By Severity:
    [CRITICAL]  2
    [HIGH    ]  15
    [MEDIUM  ]  43
    [LOW     ]  201
    [INFO    ]  631

  By Category:
    authentication               512
    execution                    201
    defense_evasion              89
    persistence                  54
    privilege_escalation         36

  Findings by Severity:
    [CRITICAL]  1
    [HIGH    ]  2
════════════════════════════════════════════════════════════════════════════

════════════════════════════════════════════════════════════════════════════
  BEHAVIORAL FINDINGS  (3 findings)
════════════════════════════════════════════════════════════════════════════

  [CRITICAL]  [CORR-002]  Brute Force Followed by Successful Logon
  ────────────────────────────────────────────────────────────────────────
    Brute force from 192.168.1.100 (14 failures) succeeded —
    'jsmith' logged on 8s after last failure

    MITRE    :  T1110 — Brute Force
    First seen: 2024-01-15T10:01:45+00:00
    Events    :  15 contributing events
    Context   :  source_ip: 192.168.1.100  |  compromised_user: jsmith

  [HIGH    ]  [CORR-009]  Scheduled Task Created
  ────────────────────────────────────────────────────────────────────────
    Scheduled task '\Updates\WindowsTelemetry' created by 'jsmith'
    at 2024-01-15T10:09:12+00:00

    MITRE    :  T1053.005 — Scheduled Task/Job: Scheduled Task
    First seen: 2024-01-15T10:09:12+00:00

════════════════════════════════════════════════════════════════════════════

[5/6] Generating HTML report...
          HTML report written to report.html

[6/6] Exporting JSON report...
          JSON report written to report.json
```

---

## JSON output schema

```json
{
  "meta": {
    "generated_at": "2024-01-15T10:15:00+00:00",
    "source_file":  "Security.evtx",
    "tool":         "winlog-soc-analyzer",
    "version":      "1.0.0",
    "total_events": 1247,
    "known_events": 892,
    "findings_count": 3
  },
  "severity_counts":  { "critical": 2, "high": 15, "medium": 43 },
  "category_counts":  { "authentication": 512, "execution": 201 },
  "findings": [
    {
      "rule_id":     "CORR-002",
      "title":       "Brute Force Followed by Successful Logon",
      "severity":    "critical",
      "mitre_technique": "T1110",
      "mitre_name":  "Brute Force",
      "description": "Brute force from 192.168.1.100 (14 failures) succeeded...",
      "first_seen":  "2024-01-15T10:01:45+00:00",
      "last_seen":   "2024-01-15T10:02:33+00:00",
      "event_count": 15,
      "contributing_event_ids": [4625, 4625, 4625, 4624],
      "context": {
        "source_ip":        "192.168.1.100",
        "compromised_user": "jsmith",
        "failure_count":    14
      }
    }
  ],
  "events": [ ... ]
}
```

---

## Module overview

| Module | Role |
|---|---|
| `analyzer.py` | Main pipeline — orchestrates all six stages, argparse CLI |
| `log_parser.py` | Stage 1 — `.evtx` parser, extracts all key security fields |
| `event_classifier.py` | Stage 2 — attaches MITRE, severity, and analyst notes to each event |
| `event_intelligence.py` | Knowledge base — 35+ Event IDs with full security context |
| `correlator.py` | Stage 3 — nine behavioral detection rules, raises structured findings |
| `formatter.py` | Stage 4 — ANSI colour-coded terminal report |
| `reporter.py` | Stage 5 — self-contained HTML report generator |
| `tests/test_correlator.py` | 40 unit tests — all nine correlation rules, edge cases, output contract |
| `tests/test_event_intelligence.py` | 46 unit tests — knowledge base integrity, severity ordering, known Event IDs |
| `tests/test_log_parser.py` | 35 unit tests — timestamp parsing, field extraction, classifier integration |

---

## Requirements

- Python 3.8 or later
- `python-evtx==0.7.4` (for reading `.evtx` files — see `requirements.txt`)

---

## Running the demo

No `.evtx` file needed. Run the built-in demo to see all 9 correlation rules fire against a synthetic attack scenario (external brute force → lateral movement → persistence → defense evasion):

```bash
python3 generate_demo.py
```

Outputs a terminal report, `demo_report.html`, and `demo_report.json`.

---

## Running tests

```bash
pip install pytest
python3 -m pytest tests/ -v
```

---

## Disclaimer

This tool is intended for authorised security investigations, SOC triage work, incident response, and educational use. Always obtain written permission before analysing logs from systems you do not own or have explicit authorisation to examine. The author accepts no liability for misuse.

---

## Author

**AsmithTank77-droid**  
Security analyst | Python developer
