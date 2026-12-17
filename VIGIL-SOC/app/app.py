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
st.sidebar.info("MISP: planned (not integrated)")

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
