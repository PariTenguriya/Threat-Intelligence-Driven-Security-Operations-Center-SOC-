"""VIGIL-SOC dashboard. Run from the VIGIL-SOC folder:
    streamlit run app/app.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pandas as pd
import streamlit as st

from backend.connectors.ollama_client import OllamaClient, OllamaError
from backend.connectors.wazuh_indexer import get_connector
from config.settings import Settings

st.set_page_config(page_title="VIGIL-SOC", layout="wide")
st.title("VIGIL-SOC: Command Center")
settings = Settings.load()

# Integration status. Honest labels: only "reachable" is checked here, nothing is "verified".
st.sidebar.header("Integrations")
if settings.data_mode == "live":
    st.sidebar.success("Wazuh: LIVE mode (read-only)")
else:
    st.sidebar.warning("Wazuh: SAMPLE data (synthetic)")
try:
    models = OllamaClient(settings).list_models()
    st.sidebar.success(f"Ollama: reachable ({len(models)} models)")
except OllamaError:
    st.sidebar.error("Ollama: not reachable")
if settings.misp_url and settings.misp_api_key:
    st.sidebar.info("MISP: configured (not verified until a live lookup succeeds)")
else:
    st.sidebar.info("MISP: not configured")

limit = st.sidebar.slider("Max alerts", 10, 500, 100)
min_level = st.sidebar.slider("Minimum rule level", 0, 15, 0)

if settings.data_mode != "live":
    st.warning("SAMPLE MODE: these are synthetic alerts, not real detections.")

try:
    alerts = get_connector(settings).fetch_alerts(limit=limit, min_level=min_level)
except Exception as exc:  # never silently fall back to fake data
    st.error(f"Could not load alerts: {exc}")
    st.stop()
if not alerts:
    st.info("No alerts returned.")
    st.stop()

st.dataframe(pd.DataFrame([{
    "time": a.timestamp, "sev": a.severity, "level": a.rule_level, "rule": a.rule_id,
    "description": a.rule_description, "agent": a.agent_name,
    "mitre": ", ".join(a.mitre_ids), "source": a.source} for a in alerts]),
    use_container_width=True)

i = st.selectbox("Inspect alert", range(len(alerts)),
                 format_func=lambda n: f"{alerts[n].timestamp} | {alerts[n].rule_description}")
alert = alerts[i]
left, right = st.columns(2)
with left:
    st.subheader("Raw alert")
    st.json(alert.raw)
with right:
    st.subheader("AI analyst (explain-only)")
    if st.button("Analyse with Ollama"):
        try:
            with st.spinner("Local model is thinking..."):
                res = OllamaClient(settings).analyse(alert)
            st.markdown(res.text)
            st.caption(f"Model: {res.model}. {res.note}")
        except OllamaError as exc:
            st.error(str(exc))

from modules import threat_intel

st.divider()
threat_intel.render(alert, settings)

# ---- Incident workspace (records analyst decisions; performs NO response actions) ----
from backend.incident_service import IncidentService
from core.incident import TRANSITIONS

st.divider()
st.header("Incident workspace")
svc = IncidentService()
analyst = st.sidebar.text_input("Analyst name", "analyst")
if st.button("Open incident from selected alert"):
    inc = svc.create_from_alert(alert, analyst)
    st.session_state["inc"] = inc.incident_id

incidents = svc.list()
if incidents:
    ids = [x.incident_id for x in incidents]
    cur = st.session_state.get("inc", ids[-1])
    sel = st.selectbox("Incident", ids, index=ids.index(cur) if cur in ids else 0,
                       format_func=lambda k: f"{k} | {svc.get(k).status} | {svc.get(k).title}")
    inc = svc.get(sel)
    st.write(f"**{inc.title}**: severity {inc.severity}, status `{inc.status}`")
    new_status = st.selectbox("Change status", sorted(TRANSITIONS[inc.status]))
    if st.button("Apply status"):
        inc.set_status(new_status, analyst); svc.save(inc); st.rerun()
    note = st.text_area("Add note")
    if st.button("Save note") and note.strip():
        inc.add_note(note, analyst); svc.save(inc); st.rerun()
    st.caption("Containment is a human decision made outside this app; it is only recorded here.")
    st.subheader("Audit trail")
    st.table([vars(a) for a in inc.audit])
else:
    st.info("No incidents yet.")
