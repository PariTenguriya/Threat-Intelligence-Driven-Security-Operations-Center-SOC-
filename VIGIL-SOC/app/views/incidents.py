from html import escape

import pandas as pd
import streamlit as st

from app import components as ui
from app.theme import SEV_COLOR
from backend.incident_service import IncidentService
from core.incident import TRANSITIONS

STATUS_COLOR = {"new": "#38bdf8", "investigating": "#f5c542", "contained": "#8b5cf6",
                "resolved": "#34d399", "false_positive": "#64748b"}


def render(alerts, settings) -> None:
    ui.header("Incident Management",
              "Records analyst decisions. This app performs no containment or response actions.")
    svc = IncidentService()
    analyst = st.session_state.get("analyst", "analyst")

    with st.expander("Open a new incident from an alert", expanded=not svc.list()):
        if alerts:
            a = ui.alert_picker(alerts)
            if st.button("Open incident"):
                st.session_state["inc"] = svc.create_from_alert(a, analyst).incident_id
                st.rerun()
        else:
            st.info("No alerts loaded.")

    incs = svc.list()
    if not incs:
        st.info("No incidents yet.")
        return
    c = st.columns(len(STATUS_COLOR))
    for col, (s, color) in zip(c, STATUS_COLOR.items()):
        with col:
            ui.kpi(s.replace("_", " "), sum(i.status == s for i in incs), "", color)
    st.write("")
    st.dataframe(pd.DataFrame([{"id": i.incident_id, "status": i.status, "severity": i.severity,
                                "title": i.title, "notes": len(i.notes),
                                "events": len(i.audit)} for i in incs]),
                 hide_index=True, width="stretch")

    ids = [i.incident_id for i in incs]
    cur = st.session_state.get("inc")
    sel = st.selectbox("Open incident", ids, index=ids.index(cur) if cur in ids else len(ids) - 1)
    inc = svc.get(sel)
    st.markdown(f'### {escape(inc.title)} &nbsp; {ui.badge(inc.status.replace("_", " "), STATUS_COLOR[inc.status])} '
                f'{ui.sev_badge(inc.severity)}', unsafe_allow_html=True)

    a, b = st.columns(2)
    with a:
        nxt = st.selectbox("Change status", sorted(TRANSITIONS[inc.status]))
        if st.button("Apply status"):
            inc.set_status(nxt, analyst); svc.save(inc); st.rerun()
        note = st.text_area("Add investigation note")
        if st.button("Save note") and note.strip():
            inc.add_note(note, analyst); svc.save(inc); st.rerun()
        st.caption("Containment is a human decision made outside this app; it is only recorded here.")
    with b:
        st.markdown("##### Notes")
        for n in reversed(inc.notes):
            st.markdown(f'<div class="vg-fact">{escape(n)}</div>', unsafe_allow_html=True)
        if not inc.notes:
            st.caption("No notes yet.")
        for s in inc.ai_summaries:
            st.markdown(f'<div class="vg-ai"><b>AI summary (unverified, {escape(s["model"])})</b><br>'
                        f'{escape(s["text"])}</div>', unsafe_allow_html=True)
    st.markdown("##### Audit trail")
    st.dataframe(pd.DataFrame([vars(e) for e in inc.audit]), hide_index=True, width="stretch")

    st.markdown("##### Report")
    from backend.connectors.misp_client import MispClient
    from backend.ioc_service import IocService
    from backend.report_service import ReportService
    ioc = IocService(MispClient(settings))
    use_intel = st.checkbox("Include live MISP lookups for linked alerts", value=False,
                            disabled=not ioc.configured,
                            help="MISP is not configured" if not ioc.configured else None)
    if st.button("Generate report"):
        rs = ReportService(ioc_service=ioc)
        md = rs.generate(inc, alerts, include_intel=use_intel)
        st.session_state["report"] = (inc.incident_id, md, str(rs.save(inc, md)))
    rep = st.session_state.get("report")
    if rep and rep[0] == inc.incident_id:
        st.caption(f"Saved locally: {rep[2]}")
        st.download_button("Download report (.md)", rep[1], file_name=f"incident-{inc.incident_id}.md",
                           mime="text/markdown")
        with st.expander("Preview", expanded=True):
            st.markdown(rep[1])
