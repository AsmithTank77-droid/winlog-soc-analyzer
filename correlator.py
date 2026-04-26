from collections import defaultdict

BRUTE_FORCE_THRESHOLD = 5
BRUTE_FORCE_WINDOW = 60        # seconds
BRUTE_FORCE_SUCCESS_WINDOW = 120
LATERAL_MOVEMENT_WINDOW = 120
ACCOUNT_BACKDOOR_WINDOW = 300
PRIVESC_WINDOW = 30

_SYSTEM_ACCOUNTS = {"", "-", "system", "local service", "network service", "anonymous logon"}


def correlate(events: list[dict]) -> list[dict]:
    findings = []
    for rule in _RULES:
        findings.extend(rule(events))
    findings.sort(key=lambda f: f["first_seen_epoch"])
    return findings


# ---------------------------------------------------------------------------
# Rule helpers
# ---------------------------------------------------------------------------

def _make_finding(rule_id, title, severity, mitre_technique, mitre_name, description, events, context=None):
    sorted_ev = sorted(events, key=lambda e: e["timestamp_epoch"])
    return {
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "mitre_technique": mitre_technique,
        "mitre_name": mitre_name,
        "description": description,
        "first_seen": sorted_ev[0]["timestamp"],
        "first_seen_epoch": sorted_ev[0]["timestamp_epoch"],
        "last_seen": sorted_ev[-1]["timestamp"],
        "event_count": len(events),
        "contributing_event_ids": [e["event_id"] for e in sorted_ev],
        "context": context or {},
    }


def _find_worst_window(events: list[dict], window_seconds: float) -> list[dict]:
    """Return the densest burst of events within window_seconds (two-pointer)."""
    if not events:
        return []
    ev = sorted(events, key=lambda e: e["timestamp_epoch"])
    best_start, best_count, left = 0, 1, 0
    for right in range(1, len(ev)):
        while ev[right]["timestamp_epoch"] - ev[left]["timestamp_epoch"] > window_seconds:
            left += 1
        if right - left + 1 > best_count:
            best_count = right - left + 1
            best_start = left
    return ev[best_start : best_start + best_count]


def _is_system(username: str) -> bool:
    return (username or "").lower() in _SYSTEM_ACCOUNTS


# ---------------------------------------------------------------------------
# CORR-001 — Brute Force
# ---------------------------------------------------------------------------

def _rule_brute_force(events: list[dict]) -> list[dict]:
    failed = [e for e in events if e["event_id"] == 4625 and e.get("source_ip")]
    by_ip: dict[str, list] = defaultdict(list)
    for e in failed:
        by_ip[e["source_ip"]].append(e)

    findings = []
    for ip, ip_events in by_ip.items():
        burst = _find_worst_window(ip_events, BRUTE_FORCE_WINDOW)
        if len(burst) < BRUTE_FORCE_THRESHOLD:
            continue
        duration = int(burst[-1]["timestamp_epoch"] - burst[0]["timestamp_epoch"])
        users = sorted({e.get("target_user", "") for e in burst if e.get("target_user")})
        findings.append(_make_finding(
            rule_id="CORR-001",
            title="Brute Force Attack",
            severity="high",
            mitre_technique="T1110",
            mitre_name="Brute Force",
            description=(
                f"{len(burst)} failed logon attempts from {ip} in {duration}s"
                + (f" targeting: {', '.join(users)}" if users else "")
            ),
            events=burst,
            context={"source_ip": ip, "targeted_users": users, "failure_count": len(burst)},
        ))
    return findings


# ---------------------------------------------------------------------------
# CORR-002 — Brute Force Followed by Successful Logon
# ---------------------------------------------------------------------------

def _rule_brute_force_success(events: list[dict]) -> list[dict]:
    failed = [e for e in events if e["event_id"] == 4625 and e.get("source_ip")]
    success = [e for e in events if e["event_id"] == 4624 and e.get("source_ip")]

    by_ip_fail: dict[str, list] = defaultdict(list)
    for e in failed:
        by_ip_fail[e["source_ip"]].append(e)

    by_ip_ok: dict[str, list] = defaultdict(list)
    for e in success:
        by_ip_ok[e["source_ip"]].append(e)

    findings = []
    for ip, ip_failures in by_ip_fail.items():
        burst = _find_worst_window(ip_failures, BRUTE_FORCE_WINDOW)
        if len(burst) < BRUTE_FORCE_THRESHOLD:
            continue
        last_fail_epoch = burst[-1]["timestamp_epoch"]
        for s in by_ip_ok.get(ip, []):
            gap = s["timestamp_epoch"] - last_fail_epoch
            if 0 <= gap <= BRUTE_FORCE_SUCCESS_WINDOW:
                user = s.get("target_user") or "unknown"
                findings.append(_make_finding(
                    rule_id="CORR-002",
                    title="Brute Force Followed by Successful Logon",
                    severity="critical",
                    mitre_technique="T1110",
                    mitre_name="Brute Force",
                    description=(
                        f"Brute force from {ip} ({len(burst)} failures) succeeded — "
                        f"'{user}' logged on {int(gap)}s after last failure"
                    ),
                    events=burst + [s],
                    context={"source_ip": ip, "compromised_user": user, "failure_count": len(burst)},
                ))
                break
    return findings


# ---------------------------------------------------------------------------
# CORR-003 — New Account Added to Security Group (account backdoor)
# ---------------------------------------------------------------------------

def _rule_account_backdoor(events: list[dict]) -> list[dict]:
    created = [e for e in events if e["event_id"] == 4720]
    group_adds = [e for e in events if e["event_id"] == 4732]

    findings = []
    seen = set()
    for c in created:
        new_user = c.get("target_user", "")
        creator = c.get("subject_user", "")
        for a in group_adds:
            gap = a["timestamp_epoch"] - c["timestamp_epoch"]
            if not (0 <= gap <= ACCOUNT_BACKDOOR_WINDOW):
                continue
            key = (c["timestamp_epoch"], a["timestamp_epoch"])
            if key in seen:
                continue
            seen.add(key)
            group = a.get("group_name") or a.get("target_user") or "unknown group"
            findings.append(_make_finding(
                rule_id="CORR-003",
                title="New Account Added to Security Group",
                severity="critical",
                mitre_technique="T1136.001",
                mitre_name="Create Account: Local Account",
                description=(
                    f"Account '{new_user or 'unknown'}' created by '{creator or 'unknown'}'"
                    f" — group membership change to '{group}' occurred {int(gap)}s later"
                ),
                events=[c, a],
                context={"new_user": new_user, "group": group, "creator": creator},
            ))
    return findings


# ---------------------------------------------------------------------------
# CORR-004 — Lateral Movement (explicit credential use + network logon)
# ---------------------------------------------------------------------------

def _rule_lateral_movement(events: list[dict]) -> list[dict]:
    explicit_cred = [e for e in events if e["event_id"] == 4648]
    net_logons = [e for e in events if e["event_id"] == 4624 and e.get("logon_type") == 3]

    findings = []
    seen = set()
    for ec in explicit_cred:
        user = ec.get("subject_user", "")
        if not user or _is_system(user):
            continue
        for nl in net_logons:
            gap = nl["timestamp_epoch"] - ec["timestamp_epoch"]
            if not (0 <= gap <= LATERAL_MOVEMENT_WINDOW):
                continue
            if nl.get("subject_user", "").lower() != user.lower() and nl.get("target_user", "").lower() != user.lower():
                continue
            key = (ec["timestamp_epoch"], nl["timestamp_epoch"])
            if key in seen:
                continue
            seen.add(key)
            target = nl.get("target_user") or "unknown"
            dest = nl.get("computer") or "unknown"
            src_ip = nl.get("source_ip") or ""
            findings.append(_make_finding(
                rule_id="CORR-004",
                title="Lateral Movement — Explicit Credentials Followed by Network Logon",
                severity="high",
                mitre_technique="T1021",
                mitre_name="Remote Services",
                description=(
                    f"'{user}' used explicit credentials then network-logged on as '{target}'"
                    f" on '{dest}' {int(gap)}s later"
                    + (f" from {src_ip}" if src_ip else "")
                ),
                events=[ec, nl],
                context={"source_user": user, "target_user": target, "destination": dest, "source_ip": src_ip},
            ))
    return findings


# ---------------------------------------------------------------------------
# CORR-005 — Privilege Escalation Sequence (remote logon + special privileges)
# ---------------------------------------------------------------------------

def _rule_privilege_escalation_sequence(events: list[dict]) -> list[dict]:
    # Only flag network (3) or remote interactive (10) logons — local admin logons are noise
    remote_logons = [e for e in events if e["event_id"] == 4624 and e.get("logon_type") in (3, 10)]
    special_privs = [e for e in events if e["event_id"] == 4672]

    findings = []
    seen = set()
    for sp in special_privs:
        user = sp.get("subject_user") or sp.get("target_user") or ""
        if _is_system(user):
            continue
        for logon in reversed(remote_logons):
            if logon["timestamp_epoch"] > sp["timestamp_epoch"]:
                continue
            gap = sp["timestamp_epoch"] - logon["timestamp_epoch"]
            if gap > PRIVESC_WINDOW:
                break
            if logon.get("target_user", "").lower() != user.lower():
                continue
            key = (logon["timestamp_epoch"], sp["timestamp_epoch"])
            if key in seen:
                continue
            seen.add(key)
            src_ip = logon.get("source_ip") or ""
            findings.append(_make_finding(
                rule_id="CORR-005",
                title="Privilege Escalation — Admin Privileges After Remote Logon",
                severity="high",
                mitre_technique="T1078.002",
                mitre_name="Valid Accounts: Domain Accounts",
                description=(
                    f"'{user}' received special privileges {int(gap)}s after remote logon"
                    + (f" from {src_ip}" if src_ip else "")
                ),
                events=[logon, sp],
                context={"user": user, "source_ip": src_ip, "logon_type": logon.get("logon_type")},
            ))
            break
    return findings


# ---------------------------------------------------------------------------
# CORR-006 — Audit Log Cleared
# ---------------------------------------------------------------------------

def _rule_log_cleared(events: list[dict]) -> list[dict]:
    findings = []
    for e in events:
        if e["event_id"] != 1102:
            continue
        actor = e.get("subject_user") or "unknown"
        findings.append(_make_finding(
            rule_id="CORR-006",
            title="Audit Log Cleared",
            severity="critical",
            mitre_technique="T1070.001",
            mitre_name="Indicator Removal: Clear Windows Event Logs",
            description=f"Windows audit log cleared by '{actor}' at {e['timestamp']}",
            events=[e],
            context={"actor": actor},
        ))
    return findings


# ---------------------------------------------------------------------------
# CORR-007 — Audit Policy Changed
# ---------------------------------------------------------------------------

def _rule_audit_policy_changed(events: list[dict]) -> list[dict]:
    findings = []
    for e in events:
        if e["event_id"] != 4719:
            continue
        actor = e.get("subject_user") or "unknown"
        findings.append(_make_finding(
            rule_id="CORR-007",
            title="Audit Policy Changed",
            severity="high",
            mitre_technique="T1562.002",
            mitre_name="Impair Defenses: Disable Windows Event Logging",
            description=f"System audit policy modified by '{actor}' at {e['timestamp']}",
            events=[e],
            context={"actor": actor},
        ))
    return findings


# ---------------------------------------------------------------------------
# CORR-008 — New Service Installed
# ---------------------------------------------------------------------------

def _rule_new_service(events: list[dict]) -> list[dict]:
    findings = []
    for e in events:
        if e["event_id"] != 7045:
            continue
        svc = e.get("service_name") or e.get("raw_data", {}).get("ServiceName") or "unknown"
        actor = e.get("subject_user") or "unknown"
        findings.append(_make_finding(
            rule_id="CORR-008",
            title="New Service Installed",
            severity="high",
            mitre_technique="T1543.003",
            mitre_name="Create or Modify System Process: Windows Service",
            description=f"Service '{svc}' installed by '{actor}' at {e['timestamp']}",
            events=[e],
            context={"service_name": svc, "actor": actor},
        ))
    return findings


# ---------------------------------------------------------------------------
# CORR-009 — Scheduled Task Persistence
# ---------------------------------------------------------------------------

def _rule_scheduled_task(events: list[dict]) -> list[dict]:
    findings = []
    for e in events:
        if e["event_id"] not in (4698, 4702):
            continue
        action = "created" if e["event_id"] == 4698 else "modified"
        task = e.get("task_name") or e.get("raw_data", {}).get("TaskName") or "unknown"
        actor = e.get("subject_user") or "unknown"
        findings.append(_make_finding(
            rule_id="CORR-009",
            title=f"Scheduled Task {action.title()}",
            severity="high",
            mitre_technique="T1053.005",
            mitre_name="Scheduled Task/Job: Scheduled Task",
            description=f"Scheduled task '{task}' {action} by '{actor}' at {e['timestamp']}",
            events=[e],
            context={"task_name": task, "actor": actor, "action": action},
        ))
    return findings


# ---------------------------------------------------------------------------
# Rule registry (order determines execution)
# ---------------------------------------------------------------------------

_RULES = [
    _rule_brute_force,
    _rule_brute_force_success,
    _rule_account_backdoor,
    _rule_lateral_movement,
    _rule_privilege_escalation_sequence,
    _rule_log_cleared,
    _rule_audit_policy_changed,
    _rule_new_service,
    _rule_scheduled_task,
]
