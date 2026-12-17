import pytest
import requests

from backend.connectors import ollama_client as oc
from backend.connectors.wazuh_indexer import SampleConnector, WazuhIndexerConnector, normalise
from config.settings import Settings


def blank_settings(tmp_path, **env):
    envf = tmp_path / ".env"
    envf.write_text("")
    return Settings.load(envf)


def test_sample_alerts_labelled_sample():
    alerts = SampleConnector().fetch_alerts()
    assert len(alerts) == 4 and all(a.source == "sample" for a in alerts)


def test_normalise_and_severity():
    a = SampleConnector().fetch_alerts()[0]
    assert a.rule_id == "100001" and a.severity == "high" and "T1059.001" in a.mitre_ids


def test_malformed_alert_does_not_raise():
    a = SampleConnector().fetch_alerts()[3]
    assert a.rule_level == 0 and a.agent_name == ""


def test_min_level_filter():
    assert len(SampleConnector().fetch_alerts(min_level=10)) == 2


def test_opensearch_hit_shape():
    a = normalise({"_id": "x", "_source": {"rule": {"id": "1", "level": 5}}}, "wazuh-live")
    assert a.alert_id == "x" and a.source == "wazuh-live"


def test_live_requires_credentials(monkeypatch, tmp_path):
    for k in ("WAZUH_INDEXER_URL", "WAZUH_INDEXER_USER", "WAZUH_INDEXER_PASSWORD"):
        monkeypatch.delenv(k, raising=False)
    with pytest.raises(RuntimeError):
        WazuhIndexerConnector(blank_settings(tmp_path)).fetch_alerts()


class FakeResp:
    def __init__(self, data, status=200):
        self._d, self.status_code = data, status

    def json(self):
        return self._d

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError("boom")


def client(tmp_path, monkeypatch, model="m"):
    monkeypatch.setenv("OLLAMA_MODEL", model)
    return oc.OllamaClient(blank_settings(tmp_path))


def test_prompt_marks_alert_as_untrusted_data():
    p = oc.build_prompt(SampleConnector().fetch_alerts()[0])
    assert "<ALERT_DATA>" in p and "untrusted" in p and "SYNTHETIC" in p


def test_ollama_analyse_ok(monkeypatch, tmp_path):
    monkeypatch.setattr(oc.requests, "post", lambda *a, **k: FakeResp({"response": " ok text "}))
    res = client(tmp_path, monkeypatch).analyse(SampleConnector().fetch_alerts()[0])
    assert res.text == "ok text" and "unverified" in res.note


def test_ollama_empty_response_is_error(monkeypatch, tmp_path):
    monkeypatch.setattr(oc.requests, "post", lambda *a, **k: FakeResp({"response": ""}))
    with pytest.raises(oc.OllamaError):
        client(tmp_path, monkeypatch).analyse(SampleConnector().fetch_alerts()[0])


def test_ollama_down_is_error(monkeypatch, tmp_path):
    def boom(*a, **k):
        raise requests.ConnectionError("down")
    monkeypatch.setattr(oc.requests, "get", boom)
    with pytest.raises(oc.OllamaError):
        client(tmp_path, monkeypatch).list_models()


def test_ollama_requires_model(monkeypatch, tmp_path):
    monkeypatch.delenv("OLLAMA_MODEL", raising=False)
    with pytest.raises(oc.OllamaError):
        oc.OllamaClient(blank_settings(tmp_path)).analyse(SampleConnector().fetch_alerts()[0])
