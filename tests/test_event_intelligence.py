import pytest
from event_intelligence import (
    EVENT_KNOWLEDGE,
    SEVERITY_ORDER,
    CATEGORIES,
    get_event,
    is_known,
)

_REQUIRED_FIELDS = {"name", "category", "severity", "mitre_technique", "mitre_name",
                    "description", "analyst_note"}


class TestEventKnowledgeBase:
    def test_minimum_coverage(self):
        assert len(EVENT_KNOWLEDGE) >= 35

    def test_all_entries_have_required_fields(self):
        for eid, intel in EVENT_KNOWLEDGE.items():
            missing = _REQUIRED_FIELDS - intel.keys()
            assert not missing, f"Event {eid} missing fields: {missing}"

    def test_all_severities_are_valid(self):
        valid = set(SEVERITY_ORDER.keys())
        for eid, intel in EVENT_KNOWLEDGE.items():
            assert intel["severity"] in valid, (
                f"Event {eid} has invalid severity: {intel['severity']}"
            )

    def test_all_categories_are_valid(self):
        for eid, intel in EVENT_KNOWLEDGE.items():
            assert intel["category"] in CATEGORIES, (
                f"Event {eid} has unknown category: {intel['category']}"
            )

    def test_all_event_ids_are_integers(self):
        for eid in EVENT_KNOWLEDGE:
            assert isinstance(eid, int), f"Non-integer key: {eid!r}"

    def test_mitre_technique_format(self):
        for eid, intel in EVENT_KNOWLEDGE.items():
            tech = intel["mitre_technique"]
            assert tech == "N/A" or tech.startswith("T"), (
                f"Event {eid} has malformed MITRE technique: {tech}"
            )


class TestKnownEventIds:
    @pytest.mark.parametrize("event_id", [
        4624, 4625, 4648, 4672, 4688, 4698, 4702, 4719, 4720,
        4732, 4776, 7045, 1102, 4663, 4946, 4947,
        4768, 4769, 4771, 4740, 4104, 4657, 4778, 4779,
        4726, 4728, 4756, 4738, 1100, 4616, 4670, 4697,
        4722, 4725, 19, 20, 21,
    ])
    def test_known_event_id_is_recognized(self, event_id):
        assert is_known(event_id), f"Event ID {event_id} should be known"


class TestGetEvent:
    def test_known_event_returns_correct_name(self):
        assert get_event(4624)["name"] == "Successful Logon"

    def test_known_event_returns_correct_severity(self):
        assert get_event(1102)["severity"] == "critical"

    def test_known_event_returns_correct_category(self):
        assert get_event(4688)["category"] == "execution"

    def test_unknown_event_returns_default(self):
        result = get_event(99999)
        assert result["name"] == "Event 99999"
        assert result["severity"] == "info"
        assert result["category"] == "unknown"
        assert result["mitre_technique"] == "N/A"

    def test_unknown_event_description_is_informative(self):
        result = get_event(12345)
        assert "No intelligence" in result["description"]


class TestIsKnown:
    def test_known_returns_true(self):
        assert is_known(4624) is True

    def test_unknown_returns_false(self):
        assert is_known(99999) is False

    def test_boundary_wmi_events(self):
        for eid in (19, 20, 21):
            assert is_known(eid) is True


class TestSeverityOrder:
    def test_critical_outranks_high(self):
        assert SEVERITY_ORDER["critical"] > SEVERITY_ORDER["high"]

    def test_high_outranks_medium(self):
        assert SEVERITY_ORDER["high"] > SEVERITY_ORDER["medium"]

    def test_medium_outranks_low(self):
        assert SEVERITY_ORDER["medium"] > SEVERITY_ORDER["low"]

    def test_low_outranks_info(self):
        assert SEVERITY_ORDER["low"] > SEVERITY_ORDER["info"]

    def test_all_five_levels_present(self):
        assert set(SEVERITY_ORDER.keys()) == {"critical", "high", "medium", "low", "info"}


class TestHighValueEvents:
    """Spot-checks on specific events that analysts depend on."""

    def test_1102_is_critical(self):
        assert get_event(1102)["severity"] == "critical"

    def test_wmi_subscription_21_is_critical(self):
        assert get_event(21)["severity"] == "critical"

    def test_4104_powershell_is_high(self):
        assert get_event(4104)["severity"] == "high"

    def test_4769_kerberoasting_is_medium(self):
        assert get_event(4769)["severity"] == "medium"

    def test_4624_logon_is_info(self):
        assert get_event(4624)["severity"] == "info"
