"""Wazuh indexer connector (READ-ONLY): only sends _search requests to
wazuh-alerts-* using a read-only user. No code path writes to or controls Wazuh."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import requests

from config.settings import ROOT, Settings
from core.models import Alert

SAMPLE_FILE = ROOT / "tests" / "fixtures" / "sample_alerts.json"


def normalise(hit: dict[str, Any], source: str) -> Alert:
    """OpenSearch hit (or bare alert dict) -> Alert. Never raises on missing fields."""
    doc = hit.get("_source", hit)
    rule = doc.get("rule", {}) or {}
    agent = doc.get("agent", {}) or {}
    mitre = rule.get("mitre", {}) or {}
    try:
        level = int(rule.get("level", 0))
    except (TypeError, ValueError):
        level = 0
    return Alert(
        alert_id=str(hit.get("_id") or doc.get("id", "")),
        timestamp=str(doc.get("timestamp", "")),
        rule_id=str(rule.get("id", "")),
        rule_description=str(rule.get("description", "")),
        rule_level=level,
        agent_id=str(agent.get("id", "")),
        agent_name=str(agent.get("name", "")),
        agent_ip=str(agent.get("ip", "")),
        mitre_ids=list(mitre.get("id", []) or []),
        mitre_tactics=list(mitre.get("tactic", []) or []),
        groups=list(rule.get("groups", []) or []),
        source=source,
        raw=doc,
    )


class WazuhIndexerConnector:
    def __init__(self, settings: Settings):
        self.s = settings

    def _verify(self) -> bool | str:
        return self.s.ca_cert or self.s.verify_tls

    def fetch_alerts(self, limit: int = 100, min_level: int = 0) -> list[Alert]:
        if not (self.s.indexer_url and self.s.indexer_user and self.s.indexer_password):
            raise RuntimeError("WAZUH_INDEXER_URL/USER/PASSWORD are not set")
        resp = requests.post(
            f"{self.s.indexer_url.rstrip('/')}/wazuh-alerts-*/_search",
            json={"size": limit, "sort": [{"timestamp": {"order": "desc"}}],
                  "query": {"range": {"rule.level": {"gte": min_level}}}},
            auth=(self.s.indexer_user, self.s.indexer_password),
            verify=self._verify(), timeout=self.s.timeout,
        )
        resp.raise_for_status()
        return [normalise(h, "wazuh-live") for h in resp.json().get("hits", {}).get("hits", [])]


class SampleConnector:
    """Synthetic alerts for development/tests. Always labelled source='sample'."""

    def __init__(self, path: Path = SAMPLE_FILE):
        self.path = path

    def fetch_alerts(self, limit: int = 100, min_level: int = 0) -> list[Alert]:
        alerts = [normalise(d, "sample") for d in json.loads(self.path.read_text(encoding="utf-8"))]
        return [a for a in alerts if a.rule_level >= min_level][:limit]


def get_connector(settings: Settings):
    return WazuhIndexerConnector(settings) if settings.data_mode == "live" else SampleConnector()
