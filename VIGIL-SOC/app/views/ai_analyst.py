from html import escape

import streamlit as st

from app import components as ui
from backend.connectors.ollama_client import OllamaClient, OllamaError
from backend.incident_service import IncidentService
from core.models import Alert


def render(alerts: list[Alert], settings) -> None:
    ui.header("AI Analyst", "Explain-only assistant. Wazuh remains the source of truth.")
    a = ui.alert_picker(alerts)
    left, right = st.columns(2)
    with left:
        st.markdown("##### Evidence (from the alert)")
        for label, val in [("Rule", f"{a.rule_id} (level {a.rule_level}, {a.severity})"),
                           ("Description", a.rule_description or "(none)"),
                           ("Agent", f"{a.agent_name or '-'} {a.agent_ip}"),
                           ("MITRE", ", ".join(a.mitre_ids) or "none mapped"),
                           ("Groups", ", ".join(a.groups) or "-"), ("Data source", a.source)]:
            st.markdown(f'<div class="vg-fact"><b>{escape(label)}:</b> {escape(val)}</div>',
                        unsafe_allow_html=True)
    with right:
        st.markdown("##### AI hypothesis (unverified)")
        store = st.session_state.setdefault("ai", {})
        if st.button("Analyse with local model"):
            try:
                with st.spinner("Local model is thinking..."):
                    store[a.alert_id] = OllamaClient(settings).analyse(a)
            except OllamaError as exc:
                st.error(str(exc))
        res = store.get(a.alert_id)
        if res:
            st.markdown('<div class="vg-ai">', unsafe_allow_html=True)
            st.markdown(res.text)
            st.markdown("</div>", unsafe_allow_html=True)
            st.caption(f"Model: {res.model}. {res.note}")
            svc = IncidentService()
            incs = svc.list()
            if incs:
                pick = st.selectbox("Attach to incident", [i.incident_id for i in incs],
                                    format_func=lambda k: f"{k} | {svc.get(k).title}")
                if st.button("Attach as unverified AI summary"):
                    inc = svc.get(pick)
                    inc.attach_ai_summary(res.text, res.model)
                    svc.save(inc)
                    st.success("Attached (marked unverified).")
        else:
            st.caption("No analysis yet. Requires Ollama running locally and OLLAMA_MODEL set.")
