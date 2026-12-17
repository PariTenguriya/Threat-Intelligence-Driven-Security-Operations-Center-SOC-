"""VIGIL-SOC dashboard router. Run from the VIGIL-SOC folder:
    streamlit run app/app.py
All backend logic lives in backend/ and core/; this file only wires pages together.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import streamlit as st

from app import components as ui
from app.theme import inject
from app.views import ai_analyst, incidents, integrations, monitoring, overview, threat_intel_page
from backend.connectors.wazuh_indexer import get_connector
from config.settings import Settings

PAGES = {
    "Overview": overview, "Threat Monitoring": monitoring, "AI Analyst": ai_analyst,
    "Threat Intelligence": threat_intel_page, "Incidents": incidents, "Integrations": integrations,
}

st.set_page_config(page_title="VIGIL-SOC", page_icon="🛡️", layout="wide")
inject()
settings = Settings.load()

with st.sidebar:
    st.markdown('<div class="vg-brand">VIGIL-SOC</div>'
                '<div class="vg-tag">AI-assisted security operations</div>', unsafe_allow_html=True)
    st.write("")
    page = st.radio("Navigate", list(PAGES), key="page", label_visibility="collapsed")
    st.divider()
    limit = st.slider("Max alerts to load", 10, 500, 100)
    min_level = st.slider("Minimum rule level", 0, 15, 0)
    st.text_input("Analyst name", "analyst", key="analyst")

ui.data_banner(settings.data_mode)

alerts, load_error = [], ""
try:
    alerts = get_connector(settings).fetch_alerts(limit=limit, min_level=min_level)
except Exception as exc:  # never silently fall back to fake data
    load_error = str(exc)

if page == "Integrations":
    integrations.render(alerts, settings, load_error)
elif load_error:
    st.error(f"Could not load alerts: {load_error}")
elif not alerts:
    st.info("No alerts returned.")
else:
    PAGES[page].render(alerts, settings)
