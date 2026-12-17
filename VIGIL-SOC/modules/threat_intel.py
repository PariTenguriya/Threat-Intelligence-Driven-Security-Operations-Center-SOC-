"""Threat-intelligence dashboard panel. Shows only real MISP lookups; if MISP is not
configured it says so and shows nothing else (no sample/mock intelligence here)."""
import streamlit as st

from backend.connectors.misp_client import MispClient
from backend.ioc_service import IocService
from config.settings import Settings
from core.models import Alert


def render(alert: Alert, settings: Settings) -> None:
    st.subheader("Threat intelligence (MISP)")
    svc = IocService(MispClient(settings))
    if not svc.configured:
        st.info("MISP is not configured. Set MISP_URL and MISP_API_KEY in .env.")
        return
    if alert.source == "sample":
        st.caption("Note: this alert is synthetic; MISP results below are real lookups of its values.")
    if st.button("Enrich alert IOCs"):
        results = svc.enrich_alert(alert)
        if not results:
            st.info("No public IOCs (IP/domain/hash) found in this alert.")
        for res in results:
            label = f"`{res.ioc.type}` {res.ioc.value}"
            if res.status == "match":
                st.error(f"MATCH: {label} ({len(res.matches)} attribute(s))")
                st.table([{"event": m.event_id, "info": m.event_info, "category": m.category,
                           "to_ids": m.to_ids, "tags": ", ".join(m.tags)} for m in res.matches])
            elif res.status == "no_match":
                st.success(f"No match: {label} (not in MISP; this does not prove it is safe)")
            else:
                st.warning(f"LOOKUP ERROR: {label}: {res.error}")
    manual = st.text_input("Manual IOC lookup (IP, domain, MD5/SHA1/SHA256)")
    if manual and st.button("Look up"):
        res = svc.lookup_value(manual)
        st.write(res.status.upper(), res.error or "")
        if res.matches:
            st.json([vars(m) for m in res.matches])
