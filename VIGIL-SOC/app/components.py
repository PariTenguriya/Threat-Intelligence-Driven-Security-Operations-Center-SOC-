"""Reusable UI pieces. Every dynamic string is HTML-escaped because alert content
is untrusted and rendered with unsafe_allow_html."""
from __future__ import annotations

from html import escape

import streamlit as st

from app.theme import CYAN, MUTED, SEV_COLOR
from core.models import Alert

STATE_COLOR = {"verified": "#34d399", "reachable": "#34d399", "live": "#34d399",
               "configured": "#22d3ee", "sample": "#f5c542", "not configured": "#64748b",
               "planned": "#8b5cf6", "error": "#ff4d6d"}


def header(title: str, subtitle: str = "") -> None:
    st.markdown(f'<div class="vg-title">{escape(title)}</div>'
                f'<div class="vg-sub">{escape(subtitle)}</div>', unsafe_allow_html=True)


def badge(text: str, color: str) -> str:
    t = escape(text)
    return (f'<span class="vg-badge" style="color:{color};border-color:{color}55;'
            f'background:{color}1a">{t}</span>')


def sev_badge(sev: str) -> str:
    return badge(sev, SEV_COLOR.get(sev, MUTED))


def kpi(label: str, value, sub: str = "", color: str = CYAN) -> None:
    st.markdown(f'<div class="vg-card"><div class="vg-kpi-label">{escape(label)}</div>'
                f'<div class="vg-kpi-value" style="color:{color}">{escape(str(value))}</div>'
                f'<div class="vg-kpi-sub">{escape(sub)}</div></div>', unsafe_allow_html=True)


def status_card(name: str, state: str, detail: str) -> None:
    c = STATE_COLOR.get(state, MUTED)
    st.markdown(f'<div class="vg-card"><div class="vg-status-name">{escape(name)} &nbsp;'
                f'{badge(state, c)}</div><div class="vg-detail">{escape(detail)}</div></div>',
                unsafe_allow_html=True)


def data_banner(mode: str) -> None:
    if mode == "live":
        color, text = "#34d399", "LIVE DATA: alerts read from the Wazuh indexer (read-only)."
    else:
        color, text = "#f5c542", "SAMPLE DATA: synthetic alerts for UI development. Not real detections or telemetry."
    st.markdown(f'<div class="vg-banner" style="color:{color};border-color:{color}55;'
                f'background:{color}14">{escape(text)}</div>', unsafe_allow_html=True)


def alert_label(a: Alert) -> str:
    return f"{a.timestamp[:19]} | {a.severity.upper()} | {a.rule_description or '(no description)'}"


def alert_picker(alerts: list[Alert], label: str = "Selected alert") -> Alert:
    """Selectbox whose choice is shared across pages via session_state."""
    ids = [a.alert_id for a in alerts]
    cur = st.session_state.get("_sel_alert")
    idx = ids.index(cur) if cur in ids else 0
    n = st.selectbox(label, range(len(alerts)), index=idx,
                     format_func=lambda i: alert_label(alerts[i]),
                     key=f"pick_{st.session_state.get('page', '')}")
    st.session_state["_sel_alert"] = alerts[n].alert_id
    return alerts[n]
