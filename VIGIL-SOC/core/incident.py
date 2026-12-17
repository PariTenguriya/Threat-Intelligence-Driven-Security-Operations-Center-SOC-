"""Incident case model: state machine, analyst notes and an append-only audit trail.
Technology-independent. It records analyst decisions; it never performs response
actions. Containment is only ever *recommended* and must be approved by a person."""
from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

STATUSES = ("new", "investigating", "contained", "resolved", "false_positive")
TRANSITIONS = {
    "new": {"investigating", "false_positive"},
    "investigating": {"contained", "resolved", "false_positive"},
    "contained": {"investigating", "resolved"},
    "resolved": {"investigating"},
    "false_positive": {"investigating"},
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class AuditEntry:
    time: str
    actor: str
    action: str
    detail: str = ""


@dataclass
class Incident:
    title: str
    alert_ids: list[str]
    severity: str
    incident_id: str = field(default_factory=lambda: uuid.uuid4().hex[:8])
    status: str = "new"
    notes: list[str] = field(default_factory=list)
    ai_summaries: list[dict] = field(default_factory=list)   # always labelled unverified
    audit: list[AuditEntry] = field(default_factory=list)

    def __post_init__(self):
        if not self.audit:
            self._log("system", "created", f"alerts={','.join(self.alert_ids)}")

    def _log(self, actor: str, action: str, detail: str = "") -> None:
        self.audit.append(AuditEntry(_now(), actor, action, detail))

    def set_status(self, new: str, actor: str) -> None:
        if new not in STATUSES:
            raise ValueError(f"unknown status: {new}")
        if new not in TRANSITIONS[self.status]:
            raise ValueError(f"cannot go from {self.status} to {new}")
        self._log(actor, "status", f"{self.status} -> {new}")
        self.status = new

    def add_note(self, text: str, actor: str) -> None:
        if not text.strip():
            raise ValueError("empty note")
        self.notes.append(text.strip())
        self._log(actor, "note", text.strip()[:80])

    def attach_ai_summary(self, text: str, model: str) -> None:
        self.ai_summaries.append({"model": model, "text": text, "verified": False})
        self._log("ai", "ai_summary_attached", f"model={model} (unverified)")

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Incident":
        d = dict(d)
        d["audit"] = [AuditEntry(**a) for a in d.get("audit", [])]
        return cls(**d)
