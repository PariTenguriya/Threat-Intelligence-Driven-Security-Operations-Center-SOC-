import pytest

from backend.connectors.wazuh_indexer import SampleConnector
from backend.incident_service import IncidentService
from core.incident import Incident


def test_valid_and_invalid_transitions():
    inc = Incident("t", ["a"], "high")
    inc.set_status("investigating", "pari")
    with pytest.raises(ValueError):
        inc.set_status("new", "pari")
    with pytest.raises(ValueError):
        inc.set_status("bogus", "pari")


def test_audit_trail_records_actions():
    inc = Incident("t", ["a"], "high")
    inc.add_note("checked parent process", "pari")
    inc.set_status("investigating", "pari")
    assert [e.action for e in inc.audit] == ["created", "note", "status"]


def test_empty_note_rejected():
    with pytest.raises(ValueError):
        Incident("t", ["a"], "low").add_note("  ", "pari")


def test_ai_summary_is_marked_unverified():
    inc = Incident("t", ["a"], "low")
    inc.attach_ai_summary("text", "m")
    assert inc.ai_summaries[0]["verified"] is False


def test_persistence_roundtrip(tmp_path):
    svc = IncidentService(tmp_path)
    alert = SampleConnector().fetch_alerts()[0]
    inc = svc.create_from_alert(alert, "pari")
    inc.add_note("n", "pari")
    svc.save(inc)
    loaded = svc.get(inc.incident_id)
    assert loaded.notes == ["n"] and loaded.severity == "high"
    assert len(loaded.audit) == len(inc.audit)
    assert len(svc.list()) == 1


def test_incident_id_path_traversal_blocked(tmp_path):
    with pytest.raises(ValueError):
        IncidentService(tmp_path).get("../x")
