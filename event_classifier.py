from event_intelligence import get_event, is_known, SEVERITY_ORDER


def classify_events(events: list[dict]) -> list[dict]:
    return [classify_event(e) for e in events]


def classify_event(event: dict) -> dict:
    intel = get_event(event["event_id"])
    return {
        **event,
        "known": is_known(event["event_id"]),
        "event_name": intel["name"],
        "category": intel["category"],
        "severity": intel["severity"],
        "severity_score": SEVERITY_ORDER.get(intel["severity"], 0),
        "mitre_technique": intel["mitre_technique"],
        "mitre_name": intel["mitre_name"],
        "description": intel["description"],
        "analyst_note": intel["analyst_note"],
    }
