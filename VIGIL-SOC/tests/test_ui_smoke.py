"""Headless smoke test: every page renders in sample mode without an exception.
Sample mode only; no network except a refused localhost connection to Ollama."""
import pytest

pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest  # noqa: E402

from config.settings import ROOT  # noqa: E402

PAGES = ["Overview", "Threat Monitoring", "AI Analyst", "Threat Intelligence", "Incidents", "Integrations"]


@pytest.fixture(autouse=True)
def sample_mode(monkeypatch, tmp_path):
    monkeypatch.setenv("VIGIL_DATA_MODE", "sample")
    monkeypatch.setenv("MISP_URL", "")
    monkeypatch.setenv("MISP_API_KEY", "")
    monkeypatch.setattr("backend.incident_service.ROOT", tmp_path)   # keep test incidents out of data/


@pytest.mark.parametrize("page", PAGES)
def test_page_renders(page):
    at = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=60)
    at.session_state["page"] = page
    at.run()
    assert not at.exception, [e.value for e in at.exception]
    assert any("SAMPLE DATA" in m.value for m in at.markdown), "sample banner must be visible"


def test_open_incident_flow():
    at = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=60)
    at.session_state["page"] = "Incidents"
    at.run()
    [b for b in at.button if b.label == "Open incident"][0].click().run()
    assert not at.exception
    assert any(b.label == "Apply status" for b in at.button)


def test_generate_report_flow(monkeypatch, tmp_path):
    monkeypatch.setattr("backend.report_service.ROOT", tmp_path)
    at = AppTest.from_file(str(ROOT / "app" / "app.py"), default_timeout=60)
    at.session_state["page"] = "Incidents"
    at.run()
    [b for b in at.button if b.label == "Open incident"][0].click().run()
    [b for b in at.button if b.label == "Generate report"][0].click().run()
    assert not at.exception, [e.value for e in at.exception]
    files = list((tmp_path / "reports").glob("incident-*.md"))
    assert len(files) == 1 and "SAMPLE DATA" in files[0].read_text(encoding="utf-8")
