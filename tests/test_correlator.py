import pytest
from correlator import correlate, BRUTE_FORCE_THRESHOLD, BRUTE_FORCE_WINDOW


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _evt(event_id, *, source_ip="1.2.3.4", target_user="jsmith",
         subject_user="jsmith", logon_type=None, timestamp_epoch=0.0,
         computer="DC01", task_name="", service_name="", group_name=""):
    return {
        "event_id":       event_id,
        "timestamp":      "2024-01-01T10:00:00",
        "timestamp_epoch": timestamp_epoch,
        "source_ip":      source_ip,
        "target_user":    target_user,
        "subject_user":   subject_user,
        "logon_type":     logon_type,
        "computer":       computer,
        "task_name":      task_name,
        "service_name":   service_name,
        "group_name":     group_name,
        "raw_data":       {},
    }


def _findings_by_rule(events, rule_id):
    return [f for f in correlate(events) if f["rule_id"] == rule_id]


# ---------------------------------------------------------------------------
# CORR-001 — Brute Force
# ---------------------------------------------------------------------------

class TestBruteForce:
    def test_triggers_at_threshold(self):
        events = [_evt(4625, timestamp_epoch=float(i)) for i in range(BRUTE_FORCE_THRESHOLD)]
        assert _findings_by_rule(events, "CORR-001")

    def test_triggers_above_threshold(self):
        events = [_evt(4625, timestamp_epoch=float(i)) for i in range(20)]
        findings = _findings_by_rule(events, "CORR-001")
        assert len(findings) == 1
        assert findings[0]["context"]["failure_count"] >= BRUTE_FORCE_THRESHOLD

    def test_no_trigger_below_threshold(self):
        events = [_evt(4625, timestamp_epoch=float(i)) for i in range(BRUTE_FORCE_THRESHOLD - 1)]
        assert not _findings_by_rule(events, "CORR-001")

    def test_no_trigger_outside_window(self):
        events = [_evt(4625, timestamp_epoch=float(i * 100)) for i in range(BRUTE_FORCE_THRESHOLD)]
        assert not _findings_by_rule(events, "CORR-001")

    def test_separate_ips_produce_separate_findings(self):
        events = (
            [_evt(4625, source_ip="1.1.1.1", timestamp_epoch=float(i)) for i in range(BRUTE_FORCE_THRESHOLD)]
            + [_evt(4625, source_ip="2.2.2.2", timestamp_epoch=float(i)) for i in range(BRUTE_FORCE_THRESHOLD)]
        )
        findings = _findings_by_rule(events, "CORR-001")
        assert len(findings) == 2

    def test_no_trigger_without_source_ip(self):
        events = [_evt(4625, source_ip="", timestamp_epoch=float(i)) for i in range(BRUTE_FORCE_THRESHOLD)]
        assert not _findings_by_rule(events, "CORR-001")

    def test_finding_severity_is_high(self):
        events = [_evt(4625, timestamp_epoch=float(i)) for i in range(BRUTE_FORCE_THRESHOLD)]
        findings = _findings_by_rule(events, "CORR-001")
        assert findings[0]["severity"] == "high"

    def test_finding_contains_source_ip(self):
        events = [_evt(4625, source_ip="9.9.9.9", timestamp_epoch=float(i)) for i in range(BRUTE_FORCE_THRESHOLD)]
        findings = _findings_by_rule(events, "CORR-001")
        assert findings[0]["context"]["source_ip"] == "9.9.9.9"


# ---------------------------------------------------------------------------
# CORR-002 — Brute Force Followed by Success
# ---------------------------------------------------------------------------

class TestBruteForceSuccess:
    def test_triggers_when_success_follows_burst(self):
        events = (
            [_evt(4625, timestamp_epoch=float(i)) for i in range(BRUTE_FORCE_THRESHOLD)]
            + [_evt(4624, timestamp_epoch=float(BRUTE_FORCE_THRESHOLD) + 10)]
        )
        assert _findings_by_rule(events, "CORR-002")

    def test_no_trigger_without_success(self):
        events = [_evt(4625, timestamp_epoch=float(i)) for i in range(BRUTE_FORCE_THRESHOLD)]
        assert not _findings_by_rule(events, "CORR-002")

    def test_no_trigger_success_different_ip(self):
        events = (
            [_evt(4625, source_ip="1.1.1.1", timestamp_epoch=float(i)) for i in range(BRUTE_FORCE_THRESHOLD)]
            + [_evt(4624, source_ip="2.2.2.2", timestamp_epoch=float(BRUTE_FORCE_THRESHOLD) + 5)]
        )
        assert not _findings_by_rule(events, "CORR-002")

    def test_finding_severity_is_critical(self):
        events = (
            [_evt(4625, timestamp_epoch=float(i)) for i in range(BRUTE_FORCE_THRESHOLD)]
            + [_evt(4624, timestamp_epoch=float(BRUTE_FORCE_THRESHOLD) + 5)]
        )
        findings = _findings_by_rule(events, "CORR-002")
        assert findings[0]["severity"] == "critical"


# ---------------------------------------------------------------------------
# CORR-003 — Account Backdoor
# ---------------------------------------------------------------------------

class TestAccountBackdoor:
    def test_triggers_within_window(self):
        events = [
            _evt(4720, target_user="evil", subject_user="admin", timestamp_epoch=0.0),
            _evt(4732, target_user="Administrators", group_name="Administrators", timestamp_epoch=60.0),
        ]
        assert _findings_by_rule(events, "CORR-003")

    def test_no_trigger_outside_window(self):
        events = [
            _evt(4720, timestamp_epoch=0.0),
            _evt(4732, timestamp_epoch=400.0),
        ]
        assert not _findings_by_rule(events, "CORR-003")

    def test_finding_severity_is_critical(self):
        events = [
            _evt(4720, timestamp_epoch=0.0),
            _evt(4732, timestamp_epoch=10.0),
        ]
        findings = _findings_by_rule(events, "CORR-003")
        assert findings[0]["severity"] == "critical"

    def test_no_4732_alone_no_finding(self):
        events = [_evt(4732, timestamp_epoch=0.0)]
        assert not _findings_by_rule(events, "CORR-003")


# ---------------------------------------------------------------------------
# CORR-004 — Lateral Movement
# ---------------------------------------------------------------------------

class TestLateralMovement:
    def test_triggers_explicit_cred_then_network_logon(self):
        events = [
            _evt(4648, subject_user="jsmith", timestamp_epoch=0.0),
            _evt(4624, subject_user="jsmith", logon_type=3, timestamp_epoch=30.0),
        ]
        assert _findings_by_rule(events, "CORR-004")

    def test_no_trigger_non_network_logon(self):
        events = [
            _evt(4648, subject_user="jsmith", timestamp_epoch=0.0),
            _evt(4624, subject_user="jsmith", logon_type=2, timestamp_epoch=30.0),
        ]
        assert not _findings_by_rule(events, "CORR-004")

    def test_no_trigger_different_user(self):
        events = [
            _evt(4648, subject_user="jsmith", timestamp_epoch=0.0),
            _evt(4624, subject_user="other", target_user="other", logon_type=3, timestamp_epoch=30.0),
        ]
        assert not _findings_by_rule(events, "CORR-004")

    def test_no_trigger_system_user(self):
        events = [
            _evt(4648, subject_user="SYSTEM", timestamp_epoch=0.0),
            _evt(4624, subject_user="SYSTEM", logon_type=3, timestamp_epoch=10.0),
        ]
        assert not _findings_by_rule(events, "CORR-004")


# ---------------------------------------------------------------------------
# CORR-005 — Privilege Escalation Sequence
# ---------------------------------------------------------------------------

class TestPrivilegeEscalation:
    def test_triggers_remote_logon_then_special_privs(self):
        events = [
            _evt(4624, target_user="jsmith", logon_type=3, source_ip="10.0.0.5", timestamp_epoch=0.0),
            _evt(4672, subject_user="jsmith", timestamp_epoch=5.0),
        ]
        assert _findings_by_rule(events, "CORR-005")

    def test_no_trigger_for_system_account(self):
        events = [
            _evt(4624, target_user="SYSTEM", logon_type=3, timestamp_epoch=0.0),
            _evt(4672, subject_user="SYSTEM", timestamp_epoch=2.0),
        ]
        assert not _findings_by_rule(events, "CORR-005")

    def test_no_trigger_local_logon(self):
        events = [
            _evt(4624, target_user="jsmith", logon_type=2, timestamp_epoch=0.0),
            _evt(4672, subject_user="jsmith", timestamp_epoch=2.0),
        ]
        assert not _findings_by_rule(events, "CORR-005")

    def test_no_trigger_outside_window(self):
        events = [
            _evt(4624, target_user="jsmith", logon_type=3, timestamp_epoch=0.0),
            _evt(4672, subject_user="jsmith", timestamp_epoch=60.0),
        ]
        assert not _findings_by_rule(events, "CORR-005")


# ---------------------------------------------------------------------------
# CORR-006 — Audit Log Cleared
# ---------------------------------------------------------------------------

class TestLogCleared:
    def test_triggers_on_1102(self):
        events = [_evt(1102, subject_user="admin", timestamp_epoch=0.0)]
        findings = _findings_by_rule(events, "CORR-006")
        assert len(findings) == 1

    def test_finding_severity_is_critical(self):
        events = [_evt(1102, timestamp_epoch=0.0)]
        assert _findings_by_rule(events, "CORR-006")[0]["severity"] == "critical"

    def test_multiple_clears_produce_multiple_findings(self):
        events = [_evt(1102, timestamp_epoch=float(i)) for i in range(3)]
        assert len(_findings_by_rule(events, "CORR-006")) == 3


# ---------------------------------------------------------------------------
# CORR-007 — Audit Policy Changed
# ---------------------------------------------------------------------------

class TestAuditPolicyChanged:
    def test_triggers_on_4719(self):
        events = [_evt(4719, timestamp_epoch=0.0)]
        assert _findings_by_rule(events, "CORR-007")

    def test_finding_severity_is_high(self):
        events = [_evt(4719, timestamp_epoch=0.0)]
        assert _findings_by_rule(events, "CORR-007")[0]["severity"] == "high"


# ---------------------------------------------------------------------------
# CORR-008 — New Service Installed
# ---------------------------------------------------------------------------

class TestNewService:
    def test_triggers_on_7045(self):
        events = [_evt(7045, service_name="evildaemon", timestamp_epoch=0.0)]
        assert _findings_by_rule(events, "CORR-008")

    def test_finding_severity_is_high(self):
        events = [_evt(7045, timestamp_epoch=0.0)]
        assert _findings_by_rule(events, "CORR-008")[0]["severity"] == "high"


# ---------------------------------------------------------------------------
# CORR-009 — Scheduled Task Persistence
# ---------------------------------------------------------------------------

class TestScheduledTask:
    def test_triggers_on_4698(self):
        events = [_evt(4698, task_name="\\EvilTask", timestamp_epoch=0.0)]
        assert _findings_by_rule(events, "CORR-009")

    def test_triggers_on_4702(self):
        events = [_evt(4702, task_name="\\EvilTask", timestamp_epoch=0.0)]
        assert _findings_by_rule(events, "CORR-009")

    def test_action_label_created_for_4698(self):
        events = [_evt(4698, timestamp_epoch=0.0)]
        findings = _findings_by_rule(events, "CORR-009")
        assert findings[0]["context"]["action"] == "created"

    def test_action_label_modified_for_4702(self):
        events = [_evt(4702, timestamp_epoch=0.0)]
        findings = _findings_by_rule(events, "CORR-009")
        assert findings[0]["context"]["action"] == "modified"


# ---------------------------------------------------------------------------
# General correlate() output contract
# ---------------------------------------------------------------------------

class TestCorrelateContract:
    def test_returns_list(self):
        assert isinstance(correlate([]), list)

    def test_empty_events_returns_empty(self):
        assert correlate([]) == []

    def test_findings_sorted_by_first_seen(self):
        events = (
            [_evt(1102, timestamp_epoch=100.0)]
            + [_evt(4719, timestamp_epoch=50.0)]
        )
        findings = correlate(events)
        epochs = [f["first_seen_epoch"] for f in findings]
        assert epochs == sorted(epochs)

    def test_each_finding_has_required_fields(self):
        events = [_evt(1102, timestamp_epoch=0.0)]
        for f in correlate(events):
            for field in ("rule_id", "title", "severity", "mitre_technique",
                          "mitre_name", "description", "first_seen",
                          "last_seen", "first_seen_epoch", "event_count",
                          "contributing_event_ids", "context"):
                assert field in f, f"Missing field '{field}' in finding"
