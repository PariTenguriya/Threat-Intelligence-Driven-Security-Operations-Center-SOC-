import pandas as pd
import streamlit as st

from app import components as ui
from app.theme import SEV_COLOR, SEV_ORDER
from core.models import Alert


def render(alerts: list[Alert], settings) -> None:
    ui.header("Threat Monitoring", "Alert queue from the Wazuh indexer (read-only).")
    f1, f2 = st.columns([1, 2])
    sevs = f1.multiselect("Severity", SEV_ORDER, default=SEV_ORDER)
    query = f2.text_input("Search (rule, description, agent, MITRE)").strip().lower()

    shown = [a for a in alerts if a.severity in sevs and (not query or query in " ".join(
        [a.rule_id, a.rule_description, a.agent_name, *a.mitre_ids]).lower())]
    st.caption(f"{len(shown)} of {len(alerts)} loaded alerts")
    if not shown:
        st.info("No alerts match the filters.")
        return

    df = pd.DataFrame([{"time": a.timestamp[:19], "severity": a.severity, "level": a.rule_level,
                        "rule": a.rule_id, "description": a.rule_description or "(no description)",
                        "agent": a.agent_name or "-", "MITRE": ", ".join(a.mitre_ids),
                        "source": a.source} for a in shown])
    style = df.style.map(lambda v: f"color:{SEV_COLOR.get(v, 'inherit')};font-weight:700", subset=["severity"])
    st.dataframe(style, hide_index=True, width="stretch")

    st.markdown("##### Alert detail")
    a = ui.alert_picker(shown)
    c = st.columns(4)
    with c[0]: ui.kpi("Severity", a.severity.upper(), f"rule level {a.rule_level}", SEV_COLOR[a.severity])
    with c[1]: ui.kpi("Rule", a.rule_id or "-", a.rule_description or "(no description)")
    with c[2]: ui.kpi("Agent", a.agent_name or "-", a.agent_ip or "")
    with c[3]: ui.kpi("MITRE", ", ".join(a.mitre_ids) or "-", ", ".join(a.mitre_tactics))
    with st.expander("Raw alert JSON"):
        st.json(a.raw)
