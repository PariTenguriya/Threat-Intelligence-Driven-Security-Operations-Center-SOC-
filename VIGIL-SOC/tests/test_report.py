from backend.connectors.misp_client import LookupResult, MispMatch
from backend.connectors.wazuh_indexer import SampleConnector
from backend.report_service import ReportService
from core.incident import Incident
from core.ioc import IOC
from core.report import build_markdown


def make(alerts):
    inc = Incident("Encoded PS", [alerts[0].alert_id], alerts[0].severity)
    inc.add_note("checked parent | process\nsecond line", "pari")
    inc.set_status("investigating", "pari")
    return inc


def test_sections_and_sample_banner():
    al = SampleConnector().fetch_alerts()
    md = build_markdown(make(al), al, generated_at="2026-12-17T00:00:00+00:00")
    for h in ("## 1. Evidence", "## 2. Threat intelligence", "## 3. Analyst notes",
              "## 4. AI-generated analysis (unverified", "## 5. Timeline", "## 6. Response actions"):
        assert h in md
    assert "SAMPLE DATA" in md and "SYNTHETIC: Encoded PowerShell" in md
    assert "performed **no** containment" in md
    assert "No MISP lookup was performed" in md


def test_ai_text_only_in_unverified_section_and_quoted():
    al = SampleConnector().fetch_alerts()
    inc = make(al)
    inc.attach_ai_summary("line1\nline2", "m1")
    md = build_markdown(inc, al)
    ai = md.split("## 4.")[1].split("## 5.")[0]
    assert "> line1" in ai and "> line2" in ai and "unverified" in ai
    assert "line1" not in md.split("## 4.")[0]


def test_untrusted_text_cannot_break_table():
    al = SampleConnector().fetch_alerts()
    al[0].rule_description = "evil | cell\nnew row"
    md = build_markdown(make(al), al)
    assert "evil \\| cell new row" in md


def test_missing_alert_is_stated_not_invented():
    al = SampleConnector().fetch_alerts()
    inc = Incident("t", ["GONE"], "low")
    assert "not in the currently loaded alert set" in build_markdown(inc, al)


def test_intel_match_nomatch_error_rendered_distinctly():
    al = SampleConnector().fetch_alerts()
    m = MispMatch("1", "9", "SYNTH event", "c", "ip-dst", "1.2.3.4", True)
    intel = [LookupResult(IOC("1.2.3.4", "ip"), "match", [m]),
             LookupResult(IOC("evil.example.invalid", "domain"), "no_match"),
             LookupResult(IOC("a" * 64, "sha256"), "error", error="MISP request timed out")]
    md = build_markdown(make(al), al, intel)
    assert "| match |" in md and "event 9: SYNTH event" in md
    assert "does not prove it is benign" in md and "timed out" in md


def test_save_writes_file_and_rejects_bad_id(tmp_path):
    al = SampleConnector().fetch_alerts()
    inc = make(al)
    rs = ReportService(directory=tmp_path)
    p = rs.save(inc, rs.generate(inc, al))
    assert p.exists() and "Incident Report" in p.read_text(encoding="utf-8")
    inc.incident_id = "../x"
    import pytest
    with pytest.raises(ValueError):
        rs.save(inc, "x")
