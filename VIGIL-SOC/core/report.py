"""Incident report builder (pure function, no I/O, no network).

Principles:
- Evidence (from Wazuh alerts), threat intelligence (MISP) and AI text are
  separate sections, each labelled with its provenance.
- AI text is always shown as unverified hypothesis.
- The report states that VIGIL-SOC performed no response actions.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Iterable

from core.incident import Incident
from core.models import Alert


def _cell(v: object) -> str:
    """Make text safe for one Markdown table cell."""
    s = str(v).replace("\r", " ").replace("\n", " ").replace("|", "\\|")
    return s.strip() or "-"


def _quote(text: str) -> str:
    return "\n".join("> " + line for line in text.strip().splitlines()) or ">"


def build_markdown(incident: Incident, alerts: Iterable[Alert], intel: list | None = None,
                   generated_at: str | None = None) -> str:
    """`intel` is a list of LookupResult-like objects (ioc, status, matches, error) or None
    if no MISP lookup was performed."""
    alerts = list(alerts)
    by_id = {a.alert_id: a for a in alerts}
    now = generated_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
    sources = sorted({a.source for a in alerts}) or ["unknown"]
    out: list[str] = [f"# Incident Report: {_cell(incident.title)}", ""]

    if "sample" in sources:
        out += ["> **SAMPLE DATA:** this report contains synthetic alerts. It is not a real incident.", ""]

    out += ["| Field | Value |", "|---|---|",
            f"| Incident ID | {_cell(incident.incident_id)} |",
            f"| Status | {_cell(incident.status)} |",
            f"| Severity (highest linked rule) | {_cell(incident.severity)} |",
            f"| Alert data source | {_cell(', '.join(sources))} |",
            f"| Report generated (UTC) | {_cell(now)} |", ""]

    out += ["## 1. Evidence from SIEM alerts", "",
            "Facts taken directly from Wazuh alerts.", ""]
    missing = [i for i in incident.alert_ids if i not in by_id]
    linked = [by_id[i] for i in incident.alert_ids if i in by_id]
    if linked:
        out += ["| Time | Rule | Level | Description | Agent | MITRE |", "|---|---|---|---|---|---|"]
        for a in linked:
            out.append(f"| {_cell(a.timestamp)} | {_cell(a.rule_id)} | {a.rule_level} ({a.severity}) | "
                       f"{_cell(a.rule_description)} | {_cell(a.agent_name)} {_cell(a.agent_ip) if a.agent_ip else ''} | "
                       f"{_cell(', '.join(a.mitre_ids))} |")
        out.append("")
    for i in missing:
        out.append(f"- Alert `{_cell(i)}` is not in the currently loaded alert set, so its details are not included.")
    if missing:
        out.append("")

    out += ["## 2. Threat intelligence (MISP)", ""]
    if intel is None:
        out += ["No MISP lookup was performed for this report.", ""]
    elif not intel:
        out += ["No public IOCs (IP, domain, hash) were found in the linked alerts.", ""]
    else:
        out += ["| IOC | Type | Result | Detail |", "|---|---|---|---|"]
        for r in intel:
            if r.status == "match":
                detail = "; ".join(f"event {m.event_id}: {m.event_info}" for m in r.matches[:3])
            elif r.status == "error":
                detail = r.error
            else:
                detail = "not found in MISP (this does not prove it is benign)"
            out.append(f"| {_cell(r.ioc.value)} | {_cell(r.ioc.type)} | {_cell(r.status)} | {_cell(detail)} |")
        out.append("")

    out += ["## 3. Analyst notes", ""]
    out += [f"{n}. {_cell(note)}" for n, note in enumerate(incident.notes, 1)] or ["No notes recorded."]
    out.append("")

    out += ["## 4. AI-generated analysis (unverified hypothesis)", "",
            "Written by a local language model. It has not been verified and must not be treated as evidence.", ""]
    if incident.ai_summaries:
        for s in incident.ai_summaries:
            out += [f"**Model:** {_cell(s.get('model', ''))}", "", _quote(str(s.get("text", ""))), ""]
    else:
        out += ["No AI analysis attached.", ""]

    out += ["## 5. Timeline (audit trail)", "", "| Time (UTC) | Actor | Action | Detail |", "|---|---|---|---|"]
    out += [f"| {_cell(e.time)} | {_cell(e.actor)} | {_cell(e.action)} | {_cell(e.detail)} |"
            for e in incident.audit]
    out.append("")

    out += ["## 6. Response actions", "",
            f"VIGIL-SOC performed **no** containment or response actions. The recorded case status is "
            f"`{_cell(incident.status)}`; any real response was decided and carried out by a human analyst "
            f"outside this application.", "",
            "## 7. Limitations", "",
            "- Alert details reflect the alerts loaded when the report was generated.",
            "- MISP \"no match\" means only that the indicator is absent from the configured MISP server.",
            "- AI text may be wrong or incomplete.", ""]
    return "\n".join(out)
