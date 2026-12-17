"""MISP REST client (read-only: only POST /attributes/restSearch).

The API key comes from MISP_API_KEY and is sent only in the Authorization header.
TLS verification is on by default; use MISP_CA_CERT for a self-signed lab CA.
Results distinguish match / no_match / error, so a failed lookup is never
mistaken for 'clean'."""
from __future__ import annotations

from dataclasses import dataclass, field

import requests

from config.settings import Settings
from core.ioc import IOC


class MispError(RuntimeError):
    pass


@dataclass
class MispMatch:
    attribute_id: str
    event_id: str
    event_info: str
    category: str
    type: str
    value: str
    to_ids: bool
    comment: str = ""
    tags: list[str] = field(default_factory=list)


@dataclass
class LookupResult:
    ioc: IOC
    status: str                 # "match" | "no_match" | "error"
    matches: list[MispMatch] = field(default_factory=list)
    error: str = ""
    source: str = "misp"


def _tags(attr: dict) -> list[str]:
    names = [t.get("name", "") for t in (attr.get("Tag") or []) if isinstance(t, dict)]
    ev = attr.get("Event") or {}
    names += [t.get("name", "") for t in (ev.get("Tag") or []) if isinstance(t, dict)]
    return [n for n in dict.fromkeys(names) if n]


class MispClient:
    def __init__(self, settings: Settings):
        self.s = settings
        self.base = settings.misp_url.rstrip("/")

    @property
    def configured(self) -> bool:
        return bool(self.s.misp_url and self.s.misp_api_key)

    def _verify(self) -> bool | str:
        return self.s.misp_ca_cert or self.s.misp_verify_tls

    def lookup(self, ioc: IOC) -> LookupResult:
        if not self.configured:
            return LookupResult(ioc, "error", error="MISP_URL / MISP_API_KEY not set")
        try:
            r = requests.post(
                f"{self.base}/attributes/restSearch",
                json={"returnFormat": "json", "value": ioc.value, "limit": 25,
                      "includeEventTags": True, "includeContext": True},
                headers={"Authorization": self.s.misp_api_key,
                         "Accept": "application/json", "Content-Type": "application/json"},
                verify=self._verify(), timeout=self.s.misp_timeout,
            )
        except requests.exceptions.SSLError:
            return LookupResult(ioc, "error", error="TLS verification failed (set MISP_CA_CERT)")
        except requests.exceptions.Timeout:
            return LookupResult(ioc, "error", error="MISP request timed out")
        except requests.exceptions.RequestException as exc:
            return LookupResult(ioc, "error", error=f"MISP unreachable: {type(exc).__name__}")
        if r.status_code in (401, 403):
            return LookupResult(ioc, "error", error="MISP rejected the API key (HTTP %d)" % r.status_code)
        if r.status_code >= 400:
            return LookupResult(ioc, "error", error=f"MISP HTTP {r.status_code}")
        try:
            attrs = r.json()["response"]["Attribute"]
            if not isinstance(attrs, list):
                raise TypeError
        except (ValueError, KeyError, TypeError):
            return LookupResult(ioc, "error", error="Unexpected MISP response format")
        matches = [MispMatch(
            attribute_id=str(a.get("id", "")), event_id=str(a.get("event_id", "")),
            event_info=str((a.get("Event") or {}).get("info", "")),
            category=str(a.get("category", "")), type=str(a.get("type", "")),
            value=str(a.get("value", "")), to_ids=bool(a.get("to_ids", False)),
            comment=str(a.get("comment", "")), tags=_tags(a)) for a in attrs if isinstance(a, dict)]
        return LookupResult(ioc, "match" if matches else "no_match", matches)
