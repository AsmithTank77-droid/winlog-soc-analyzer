import pytest
from log_parser import _parse_timestamp, _safe_int, _extract_event_data
import xml.etree.ElementTree as ET


class TestParseTimestamp:
    def test_valid_timestamp_returns_iso_and_epoch(self):
        ts, epoch = _parse_timestamp("2024-01-15T10:30:00.123456Z")
        assert "2024-01-15" in ts
        assert epoch > 0

    def test_valid_timestamp_microseconds_padded(self):
        ts, epoch = _parse_timestamp("2024-01-15T10:30:00.1Z")
        assert epoch > 0

    def test_invalid_timestamp_returns_original_and_zero(self):
        ts, epoch = _parse_timestamp("not-a-timestamp")
        assert ts == "not-a-timestamp"
        assert epoch == 0.0

    def test_empty_string_returns_empty_and_zero(self):
        ts, epoch = _parse_timestamp("")
        assert ts == ""
        assert epoch == 0.0

    def test_truncates_subseconds_to_six_digits(self):
        ts, epoch = _parse_timestamp("2024-06-01T00:00:00.1234567890Z")
        assert epoch > 0

    def test_epoch_is_float(self):
        _, epoch = _parse_timestamp("2024-01-15T10:30:00.000000Z")
        assert isinstance(epoch, float)

    def test_known_date_approximate_epoch(self):
        _, epoch = _parse_timestamp("2024-01-01T00:00:00.000000Z")
        assert 1704067200 <= epoch <= 1704067201


class TestSafeInt:
    def test_valid_integer_string(self):
        from log_parser import _safe_int
        assert _safe_int("3") == 3

    def test_none_returns_none(self):
        from log_parser import _safe_int
        assert _safe_int(None) is None

    def test_non_numeric_returns_none(self):
        from log_parser import _safe_int
        assert _safe_int("abc") is None

    def test_integer_passthrough(self):
        from log_parser import _safe_int
        assert _safe_int(5) == 5

    def test_float_string_returns_none(self):
        from log_parser import _safe_int
        assert _safe_int("3.14") is None


class TestExtractEventData:
    _NS = "http://schemas.microsoft.com/win/2004/08/events/event"

    def _make_xml(self, named_data: dict) -> ET.Element:
        root = ET.Element("Event", xmlns=self._NS)
        ed   = ET.SubElement(root, f"{{{self._NS}}}EventData")
        for name, value in named_data.items():
            d = ET.SubElement(ed, f"{{{self._NS}}}Data", Name=name)
            d.text = value
        return root

    def test_extracts_named_fields(self):
        root   = self._make_xml({"SubjectUserName": "alice", "IpAddress": "10.0.0.1"})
        result = _extract_event_data(root)
        assert result["SubjectUserName"] == "alice"
        assert result["IpAddress"] == "10.0.0.1"

    def test_ignores_elements_without_name(self):
        root = ET.Element("Event")
        ed   = ET.SubElement(root, f"{{{self._NS}}}EventData")
        d    = ET.SubElement(ed, f"{{{self._NS}}}Data")
        d.text = "anonymous"
        result = _extract_event_data(root)
        assert result == {}

    def test_empty_event_data_returns_empty_dict(self):
        root = ET.Element("Event")
        ET.SubElement(root, f"{{{self._NS}}}EventData")
        assert _extract_event_data(root) == {}

    def test_strips_whitespace_from_values(self):
        root   = self._make_xml({"TargetUserName": "  bob  "})
        result = _extract_event_data(root)
        assert result["TargetUserName"] == "bob"

    def test_missing_event_data_section_returns_empty(self):
        root = ET.Element("Event")
        assert _extract_event_data(root) == {}


class TestEventClassifierIntegration:
    """Verify classifier correctly enriches events from intelligence base."""

    def _base_event(self, event_id: int) -> dict:
        return {
            "event_id":        event_id,
            "timestamp":       "2024-01-01T00:00:00",
            "timestamp_epoch": 0.0,
            "computer":        "TESTPC",
            "provider":        "",
            "channel":         "",
            "subject_user":    "",
            "target_user":     "",
            "target_domain":   "",
            "source_ip":       "",
            "source_port":     "",
            "logon_type":      None,
            "process_name":    "",
            "command_line":    "",
            "service_name":    "",
            "task_name":       "",
            "group_name":      "",
            "raw_data":        {},
        }

    def test_known_event_classified_correctly(self):
        from event_classifier import classify_event
        result = classify_event(self._base_event(4624))
        assert result["known"] is True
        assert result["event_name"] == "Successful Logon"
        assert result["severity"] == "info"
        assert result["category"] == "authentication"

    def test_unknown_event_flagged_as_not_known(self):
        from event_classifier import classify_event
        result = classify_event(self._base_event(99999))
        assert result["known"] is False
        assert result["category"] == "unknown"

    def test_critical_event_has_high_severity_score(self):
        from event_classifier import classify_event
        from event_intelligence import SEVERITY_ORDER
        result = classify_event(self._base_event(1102))
        assert result["severity_score"] == SEVERITY_ORDER["critical"]

    def test_classified_event_preserves_original_fields(self):
        from event_classifier import classify_event
        base   = self._base_event(4688)
        result = classify_event(base)
        assert result["computer"] == "TESTPC"
        assert result["event_id"] == 4688
