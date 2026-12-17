"""IOC enrichment workflow: alert -> IOCs -> MISP lookups -> results.
Results are intelligence context only; they never change Wazuh severity and are
kept separate from AI text."""
from __future__ import annotations

from backend.connectors.misp_client import LookupResult, MispClient
from core.ioc import IOC, classify, extract_iocs
from core.models import Alert

MAX_IOCS = 10     # protect MISP and the UI from alerts with huge field lists


class IocService:
    def __init__(self, client: MispClient):
        self.client = client

    @property
    def configured(self) -> bool:
        return self.client.configured

    def enrich_alert(self, alert: Alert) -> list[LookupResult]:
        return [self.client.lookup(i) for i in extract_iocs(alert)[:MAX_IOCS]]

    def lookup_value(self, value: str) -> LookupResult:
        """Manual analyst lookup; invalid input becomes an error result, not an exception."""
        try:
            ioc = classify(value)
        except ValueError as exc:
            return LookupResult(IOC(value[:60], "invalid"), "error", error=str(exc))
        return self.client.lookup(ioc)
