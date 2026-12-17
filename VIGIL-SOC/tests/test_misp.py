"""All MISP responses here are SYNTHETIC mocks (arbitrary public-format IPs (not real indicators),
.invalid domains, made-up hashes). They test our code, not real threat intel."""
import pytest
import requests

from backend.connectors import misp_client as mc
from backend.connectors.misp_client import MispClient
from backend.ioc_service import IocService
from config.settings import Settings
from core.ioc import IOC, classify, extract_iocs
from core.models import Alert

SHA256 = "a" * 64
MD5 = "b" * 32
SHA1 = "c" * 40


def settings(tmp_path, monkeypatch, url="https://misp.test", key="SECRETKEY", **env):
    for k, v in {"MISP_URL": url, "MISP_API_KEY": key, **env}.items():
        monkeypatch.setenv(k, v)
    f = tmp_path / ".env"
    f.write_text("")
    return Settings.load(f)


class Resp:
    def __init__(self, data=None, status=200, bad_json=False):
        self._d, self.status_code, self._bad = data, status, bad_json

    def json(self):
        if self._bad:
            raise ValueError("not json")
        return self._d


def attr(**kw):
    base = {"id": "7", "event_id": "3", "category": "Network activity", "type": "ip-dst",
            "value": "1.2.3.4", "to_ids": True, "comment": "synthetic",
            "Event": {"info": "SYNTHETIC event"}, "Tag": [{"name": "tlp:green"}]}
    base.update(kw)
    return base


def alert(raw):
    return Alert("1", "t", "1", "d", 5, "001", "host", raw=raw)


# ---- IOC model ----
def test_classify_types():
    assert classify("1.2.3.4").type == "ip"
    assert classify("Evil.Example.invalid.").value == "evil.example.invalid"
    assert classify(MD5).type == "md5" and classify(SHA1).type == "sha1" and classify(SHA256.upper()).value == SHA256


@pytest.mark.parametrize("bad", ["", "not an ioc", "abc123", "http://x.y/z", "1.2.3"])
def test_classify_rejects_garbage(bad):
    with pytest.raises(ValueError):
        classify(bad)


def test_extract_skips_private_ips_and_dedupes():
    a = alert({"data": {"win": {"eventdata": {
        "destinationIp": "192.168.56.20", "queryName": "evil.example.invalid",
        "hashes": f"SHA1={SHA1},MD5={MD5},SHA256={SHA256}"}}, "srcip": "1.2.3.4"},
        "syscheck": {"sha256_after": SHA256}})
    got = {(i.type, i.value) for i in extract_iocs(a)}
    assert ("ip", "192.168.56.20") not in got
    assert got == {("domain", "evil.example.invalid"), ("sha1", SHA1), ("md5", MD5),
                   ("sha256", SHA256), ("ip", "1.2.3.4")}
    assert len(extract_iocs(a)) == 5


def test_extract_tolerates_odd_shapes():
    assert extract_iocs(alert({"data": "string", "syscheck": None})) == []


# ---- client ----
def test_match_with_event_context(monkeypatch, tmp_path):
    seen = {}

    def post(url, **kw):
        seen.update(url=url, **kw)
        return Resp({"response": {"Attribute": [attr()]}})
    monkeypatch.setattr(mc.requests, "post", post)
    res = MispClient(settings(tmp_path, monkeypatch)).lookup(IOC("1.2.3.4", "ip"))
    assert res.status == "match" and res.matches[0].event_info == "SYNTHETIC event"
    assert res.matches[0].tags == ["tlp:green"] and res.matches[0].to_ids is True
    assert seen["verify"] is True and seen["timeout"] == 10          # secure defaults
    assert seen["headers"]["Authorization"] == "SECRETKEY"
    assert seen["url"].endswith("/attributes/restSearch")


def test_no_match(monkeypatch, tmp_path):
    monkeypatch.setattr(mc.requests, "post", lambda *a, **k: Resp({"response": {"Attribute": []}}))
    assert MispClient(settings(tmp_path, monkeypatch)).lookup(IOC("1.2.3.4", "ip")).status == "no_match"


@pytest.mark.parametrize("exc,text", [
    (requests.exceptions.Timeout(), "timed out"),
    (requests.exceptions.SSLError(), "TLS"),
    (requests.exceptions.ConnectionError(), "unreachable"),
])
def test_network_failures_are_errors_not_no_match(monkeypatch, tmp_path, exc, text):
    def boom(*a, **k):
        raise exc
    monkeypatch.setattr(mc.requests, "post", boom)
    res = MispClient(settings(tmp_path, monkeypatch)).lookup(IOC("1.2.3.4", "ip"))
    assert res.status == "error" and text in res.error


@pytest.mark.parametrize("resp,text", [
    (Resp(status=403), "rejected"), (Resp(status=500), "500"),
    (Resp(bad_json=True), "Unexpected"), (Resp({"nope": 1}), "Unexpected"),
    (Resp({"response": {"Attribute": "x"}}), "Unexpected"),
])
def test_bad_responses_are_errors(monkeypatch, tmp_path, resp, text):
    monkeypatch.setattr(mc.requests, "post", lambda *a, **k: resp)
    res = MispClient(settings(tmp_path, monkeypatch)).lookup(IOC("1.2.3.4", "ip"))
    assert res.status == "error" and text in res.error


def test_api_key_never_in_error_text(monkeypatch, tmp_path):
    monkeypatch.setattr(mc.requests, "post", lambda *a, **k: Resp(status=401))
    res = MispClient(settings(tmp_path, monkeypatch)).lookup(IOC("1.2.3.4", "ip"))
    assert "SECRETKEY" not in res.error


def test_unconfigured_is_error_and_makes_no_request(monkeypatch, tmp_path):
    def fail(*a, **k):
        raise AssertionError("must not call network")
    monkeypatch.setattr(mc.requests, "post", fail)
    res = MispClient(settings(tmp_path, monkeypatch, url="", key="")).lookup(IOC("1.2.3.4", "ip"))
    assert res.status == "error"


def test_ca_cert_and_verify_off_options(monkeypatch, tmp_path):
    seen = {}
    monkeypatch.setattr(mc.requests, "post", lambda *a, **k: seen.update(k) or Resp({"response": {"Attribute": []}}))
    MispClient(settings(tmp_path, monkeypatch, MISP_CA_CERT="/x/ca.pem")).lookup(IOC("1.2.3.4", "ip"))
    assert seen["verify"] == "/x/ca.pem"


# ---- service ----
def test_service_enriches_alert_and_validates_manual_input(monkeypatch, tmp_path):
    monkeypatch.setattr(mc.requests, "post", lambda *a, **k: Resp({"response": {"Attribute": [attr()]}}))
    svc = IocService(MispClient(settings(tmp_path, monkeypatch)))
    results = svc.enrich_alert(alert({"data": {"srcip": "1.2.3.4"}}))
    assert [r.status for r in results] == ["match"]
    bad = svc.lookup_value("not an ioc")
    assert bad.status == "error" and bad.ioc.type == "invalid"
