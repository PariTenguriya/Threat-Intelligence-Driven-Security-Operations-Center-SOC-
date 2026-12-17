"""Visual theme: palette and CSS. Presentation only, no logic."""
import streamlit as st

SEV_COLOR = {"critical": "#ff4d6d", "high": "#ff8c42", "medium": "#f5c542", "low": "#38bdf8"}
SEV_ORDER = ["critical", "high", "medium", "low"]
CYAN, VIOLET, MUTED = "#22d3ee", "#8b5cf6", "#94a3b8"

CSS = """
<style>
.block-container {padding-top: 2.2rem; max-width: 1400px;}
h1, h2, h3 {letter-spacing: -0.01em;}
.vg-brand {font-size: 1.35rem; font-weight: 800; letter-spacing: .08em;
  background: linear-gradient(90deg,#22d3ee,#8b5cf6); -webkit-background-clip: text;
  -webkit-text-fill-color: transparent;}
.vg-tag {color:#94a3b8; font-size:.72rem; letter-spacing:.12em; text-transform:uppercase;}
.vg-title {font-size:1.7rem; font-weight:750; margin:0 0 .15rem 0;}
.vg-sub {color:#94a3b8; margin-bottom:1rem; font-size:.92rem;}
.vg-card {background: linear-gradient(160deg,#131d33,#0f172a); border:1px solid #1f2a44;
  border-radius:14px; padding:16px 18px; height:100%;}
.vg-kpi-label {color:#94a3b8; font-size:.74rem; letter-spacing:.1em; text-transform:uppercase;}
.vg-kpi-value {font-size:2.1rem; font-weight:800; line-height:1.15; margin-top:4px;}
.vg-kpi-sub {color:#64748b; font-size:.78rem; margin-top:2px;}
.vg-badge {display:inline-block; padding:2px 10px; border-radius:999px; font-size:.72rem;
  font-weight:700; letter-spacing:.05em; text-transform:uppercase; border:1px solid;}
.vg-banner {border-radius:12px; padding:10px 16px; margin-bottom:1rem; font-size:.88rem;
  border:1px solid; display:flex; gap:10px; align-items:center;}
.vg-status-name {font-weight:700; font-size:1.05rem;}
.vg-detail {color:#94a3b8; font-size:.85rem; margin-top:8px;}
.vg-fact {background:#0f172a; border-left:3px solid #22d3ee; padding:8px 12px;
  border-radius:6px; margin:6px 0; font-size:.9rem;}
.vg-ai {background:#140f2b; border:1px dashed #8b5cf6; border-radius:12px; padding:14px 16px;}
section[data-testid="stSidebar"] {border-right: 1px solid #1f2a44;}
</style>
"""


def inject() -> None:
    st.markdown(CSS, unsafe_allow_html=True)
