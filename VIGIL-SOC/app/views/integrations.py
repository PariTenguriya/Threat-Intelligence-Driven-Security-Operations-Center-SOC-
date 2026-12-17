import streamlit as st

from app import components as ui
from backend.connectors.ollama_client import OllamaClient, OllamaError
from backend.connectors.wazuh_indexer import get_connector


def render(alerts, settings, load_error: str = "") -> None:
    ui.header("Integrations",
              "States: planned, not configured, configured, reachable. 'verified' is set only by you, after an end-to-end test.")
    c1, c2 = st.columns(2)
    with c1:
        if settings.data_mode != "live":
            ui.status_card("Wazuh", "sample", "Using synthetic sample alerts. Set VIGIL_DATA_MODE=live to read the indexer.")
        elif load_error:
            ui.status_card("Wazuh", "error", load_error)
        else:
            ui.status_card("Wazuh", "reachable", f"{settings.indexer_url}: alert query succeeded (read-only).")
        st.write("")
        try:
            models = OllamaClient(settings).list_models()
            msg = f"{len(models)} model(s) installed. Configured model: {settings.ollama_model or 'not set'}."
            ui.status_card("Ollama", "reachable" if settings.ollama_model else "configured", msg)
        except OllamaError:
            ui.status_card("Ollama", "error", f"Not reachable at {settings.ollama_url}.")
    with c2:
        if settings.misp_url and settings.misp_api_key:
            ui.status_card("MISP", "configured", "URL and key set. Not verified until a real lookup succeeds.")
        else:
            ui.status_card("MISP", "not configured", "Set MISP_URL and MISP_API_KEY after the VM is repaired.")
        st.write("")
        ui.status_card("Sophos", "planned", "Syslog listener, decoder and rules are not verified.")
    st.write("")
    ui.status_card("SOAR / DevSecOps", "planned", "Design stage only. No code exists yet.")
