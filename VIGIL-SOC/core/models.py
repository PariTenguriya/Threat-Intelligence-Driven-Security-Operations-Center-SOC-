"""Normalised alert schema. Every connector must produce this, so the UI,
AI and enrichment layers never depend on raw Wazuh JSON."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Alert:
    alert_id: str
    timestamp: str            # ISO-8601 string as emitted by Wazuh
    rule_id: str
    rule_description: str
    rule_level: int           # Wazuh level 0-15
    agent_id: str
    agent_name: str
    agent_ip: str = ""
    mitre_ids: list[str] = field(default_factory=list)
    mitre_tactics: list[str] = field(default_factory=list)
    groups: list[str] = field(default_factory=list)
    source: str = "wazuh"     # provenance: "wazuh-live" or "fixture"
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def severity(self) -> str:
        # Same bands the Wazuh dashboard uses (seen in your screenshot).
        if self.rule_level >= 15:
            return "critical"
        if self.rule_level >= 12:
            return "high"
        if self.rule_level >= 7:
            return "medium"
        return "low"
