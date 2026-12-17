"""IOC model, classification and extraction from normalised alerts.
Technology-independent: no MISP calls here."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any

from core.models import Alert

HEX = re.compile(r"^[0-9a-fA-F]+$")
DOMAIN = re.compile(r"^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")
HASH_LEN = {32: "md5", 40: "sha1", 64: "sha256"}
HASH_FIELD = re.compile(r"(MD5|SHA1|SHA256)=([0-9a-fA-F]+)", re.I)


@dataclass(frozen=True)
class IOC:
    value: str
    type: str          # ip | domain | md5 | sha1 | sha256

    @property
    def is_non_public_ip(self) -> bool:
        return self.type == "ip" and not ipaddress.ip_address(self.value).is_global


def classify(value: str) -> IOC:
    """Return a validated IOC or raise ValueError."""
    v = (value or "").strip().rstrip(".")
    if not v:
        raise ValueError("empty IOC")
    try:
        return IOC(str(ipaddress.ip_address(v)), "ip")
    except ValueError:
        pass
    if HEX.match(v) and len(v) in HASH_LEN:
        return IOC(v.lower(), HASH_LEN[len(v)])
    if DOMAIN.match(v):
        return IOC(v.lower(), "domain")
    raise ValueError(f"unrecognised IOC: {v[:60]!r}")


def _dig(d: dict[str, Any], path: str) -> Any:
    for k in path.split("."):
        if not isinstance(d, dict):
            return None
        d = d.get(k)
    return d


def extract_iocs(alert: Alert, include_private: bool = False) -> list[IOC]:
    """Pull candidate IOCs from common Wazuh/Sysmon fields. Non-public IPs (RFC1918, loopback, documentation ranges) are
    skipped by default: threat feeds do not describe your own lab hosts."""
    raw = alert.raw
    cands: list[str] = []
    for path in ("data.win.eventdata.destinationIp", "data.srcip", "data.dstip",
                 "data.win.eventdata.queryName", "syscheck.sha256_after",
                 "syscheck.sha1_after", "syscheck.md5_after"):
        v = _dig(raw, path)
        if isinstance(v, str):
            cands.append(v)
    hashes = _dig(raw, "data.win.eventdata.hashes")
    if isinstance(hashes, str):
        cands += [m.group(2) for m in HASH_FIELD.finditer(hashes)]
    out: list[IOC] = []
    for c in cands:
        try:
            ioc = classify(c)
        except ValueError:
            continue
        if ioc.is_non_public_ip and not include_private:
            continue
        if ioc not in out:
            out.append(ioc)
    return out
