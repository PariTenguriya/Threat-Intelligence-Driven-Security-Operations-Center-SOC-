"""Stores incidents as JSON files under data/incidents (git-ignored, local only)."""
from __future__ import annotations

import json
from pathlib import Path

from config.settings import ROOT
from core.incident import Incident
from core.models import Alert


class IncidentService:
    def __init__(self, directory: Path | None = None):
        self.dir = directory or ROOT / "data" / "incidents"
        self.dir.mkdir(parents=True, exist_ok=True)

    def _path(self, incident_id: str) -> Path:
        if not incident_id.isalnum():          # block path tricks like ../
            raise ValueError("bad incident id")
        return self.dir / f"{incident_id}.json"

    def save(self, inc: Incident) -> None:
        self._path(inc.incident_id).write_text(json.dumps(inc.to_dict(), indent=1), encoding="utf-8")

    def create_from_alert(self, alert: Alert, actor: str) -> Incident:
        inc = Incident(title=alert.rule_description or f"Rule {alert.rule_id}",
                       alert_ids=[alert.alert_id], severity=alert.severity)
        inc._log(actor, "opened_by_analyst")
        self.save(inc)
        return inc

    def get(self, incident_id: str) -> Incident:
        return Incident.from_dict(json.loads(self._path(incident_id).read_text(encoding="utf-8")))

    def list(self) -> list[Incident]:
        return [Incident.from_dict(json.loads(p.read_text(encoding="utf-8")))
                for p in sorted(self.dir.glob("*.json"))]
