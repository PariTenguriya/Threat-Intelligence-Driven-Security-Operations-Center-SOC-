"""Builds incident reports and saves them under reports/ (git-ignored, local only)."""
from __future__ import annotations

from pathlib import Path

from backend.ioc_service import IocService
from config.settings import ROOT
from core.incident import Incident
from core.models import Alert
from core.report import build_markdown


class ReportService:
    def __init__(self, directory: Path | None = None, ioc_service: IocService | None = None):
        self.dir = directory or ROOT / "reports"
        self.ioc = ioc_service

    def generate(self, incident: Incident, alerts: list[Alert], include_intel: bool = False) -> str:
        intel = None
        if include_intel and self.ioc is not None and self.ioc.configured:
            wanted = set(incident.alert_ids)
            intel = [r for a in alerts if a.alert_id in wanted for r in self.ioc.enrich_alert(a)]
        return build_markdown(incident, alerts, intel)

    def save(self, incident: Incident, markdown: str) -> Path:
        if not incident.incident_id.isalnum():
            raise ValueError("bad incident id")
        self.dir.mkdir(parents=True, exist_ok=True)
        path = self.dir / f"incident-{incident.incident_id}.md"
        path.write_text(markdown, encoding="utf-8")
        return path
