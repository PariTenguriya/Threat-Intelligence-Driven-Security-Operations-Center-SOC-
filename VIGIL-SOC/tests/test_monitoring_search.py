from app.views.monitoring import search_text
from core.models import Alert


def _alert(event_id="", groups=None):
    raw = {"data": {"win": {"system": {"eventID": event_id}}}} if event_id else {}
    return Alert(
        alert_id="1", timestamp="2026-12-18T00:00:00", rule_id="60122",
        rule_description="Logon Failure - Unknown user or bad password", rule_level=5,
        agent_id="001", agent_name="WIN11-VICTIM", agent_ip="192.168.56.10",
        mitre_ids=["T1110"], mitre_tactics=["Credential Access"],
        groups=groups or ["windows", "authentication_failed"], raw=raw,
    )


def test_event_id_is_searchable():
    assert "4625" in search_text(_alert(event_id="4625"))


def test_rule_group_is_searchable():
    assert "authentication_failed" in search_text(_alert())


def test_existing_fields_still_searchable():
    text = search_text(_alert())
    assert "60122" in text and "win11-victim" in text and "t1110" in text


def test_missing_event_id_does_not_crash():
    assert "4625" not in search_text(_alert())
