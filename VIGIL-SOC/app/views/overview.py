import altair as alt
import pandas as pd
import streamlit as st

from app import components as ui
from app.theme import CYAN, SEV_COLOR, SEV_ORDER, VIOLET
from backend.incident_service import IncidentService
from core.models import Alert


def render(alerts: list[Alert], settings) -> None:
    ui.header("Overview", "Summary of the alerts currently loaded (not a live-monitoring claim).")
    src = "sample" if settings.data_mode != "live" else "live"
    counts = {s: sum(a.severity == s for a in alerts) for s in SEV_ORDER}
    open_inc = sum(i.status in ("new", "investigating", "contained") for i in IncidentService().list())
    techniques = {t for a in alerts for t in a.mitre_ids}

    c = st.columns(5)
    with c[0]: ui.kpi("Alerts", len(alerts), f"source: {src}")
    with c[1]: ui.kpi("Crit + High", counts["critical"] + counts["high"], "Wazuh rule level 12+", SEV_COLOR["high"])
    with c[2]: ui.kpi("Agents seen", len({a.agent_name for a in alerts if a.agent_name}), "in loaded alerts", VIOLET)
    with c[3]: ui.kpi("ATT&CK IDs", len(techniques), "in loaded alerts", CYAN)
    with c[4]: ui.kpi("Open cases", open_inc, "local case store", "#f5c542")
    st.write("")
    if not alerts:
        st.info("No alerts loaded.")
        return

    left, right = st.columns(2)
    with left:
        st.markdown("##### Alerts by severity")
        df = pd.DataFrame({"severity": SEV_ORDER, "count": [counts[s] for s in SEV_ORDER]})
        st.altair_chart(alt.Chart(df).mark_bar(cornerRadiusEnd=4).encode(
            x=alt.X("count:Q", title=None, axis=alt.Axis(tickMinStep=1)),
            y=alt.Y("severity:N", sort=SEV_ORDER, title=None),
            color=alt.Color("severity:N", legend=None,
                            scale=alt.Scale(domain=SEV_ORDER, range=[SEV_COLOR[s] for s in SEV_ORDER])),
            tooltip=["severity", "count"]).properties(height=200), width="stretch")
    with right:
        st.markdown("##### Alerts over time (loaded alerts only)")
        ts = pd.to_datetime([a.timestamp for a in alerts], errors="coerce", utc=True).dropna()
        if len(ts) == 0:
            st.caption("No parseable timestamps.")
        else:
            tdf = pd.DataFrame({"t": ts.floor("h")}).value_counts().reset_index(name="count")
            st.altair_chart(alt.Chart(tdf).mark_bar(color=CYAN, cornerRadiusEnd=4, size=28).encode(
                x=alt.X("t:T", title=None), y=alt.Y("count:Q", title=None, axis=alt.Axis(tickMinStep=1)),
                tooltip=["t", "count"]).properties(height=200), width="stretch")

    st.markdown("##### Top rules")
    rules = pd.DataFrame([{"rule": a.rule_id, "description": a.rule_description or "(no description)",
                           "level": a.rule_level} for a in alerts])
    top = rules.groupby(["rule", "description", "level"]).size().reset_index(name="alerts")
    st.dataframe(top.sort_values(["level", "alerts"], ascending=False).head(8),
                 hide_index=True, width="stretch")
