# VIGIL-SOC

An AI-assisted Security Operations application built on top of the existing SOC lab.

## Project principles
- Preserve the existing Kali, Windows, Wazuh, Sophos and MISP lab.
- Keep VIGIL-SOC as a separate application layer.
- Use read-only SIEM access initially.
- Use Ollama for local LLM-assisted alert explanation and investigation support.
- Require analyst approval for response actions.
- Clearly label integrations as planned, configured or verified.

## Initial development sequence
1. Application skeleton and configuration.
2. Wazuh alert connector.
3. Ollama analysis connector.
4. Alert normalization and investigation workflow.
5. MISP IOC enrichment connector.
6. Dashboard, reports and tests.

See the subfolders for module ownership and implementation notes.

## Current status (updated 17 Dec 2026)

| Component | Status |
|---|---|
| Config (`config/settings.py`) | implemented, unit-tested |
| Wazuh indexer connector (read-only) | implemented; **live path not yet tested against the lab** |
| Sample-alert mode (synthetic data) | implemented, labelled `sample` in the UI |
| Ollama connector (explain-only) | implemented with mocked tests; **not yet run against a real model** |
| Streamlit dashboard (`app/app.py`) | written; **not yet launched** |
| Incident workspace (status, notes, audit trail) | implemented, unit-tested; UI not manually tested |
| MISP client, IOC model, enrichment, threat-intel panel | implemented with **mocked** tests only; **not tested against a real MISP** |
| Sophos, reports | planned |

## Run (Windows PowerShell, from this folder)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pytest                      # unit tests, no lab needed
copy .env.example .env      # then edit
streamlit run app/app.py
```

## Home Dell checklist
1. Install Ollama, `ollama pull <small 3B model>`, set `OLLAMA_MODEL` in `.env`.
2. Create a read-only Wazuh indexer user; set `WAZUH_INDEXER_*`, `WAZUH_CA_CERT`, `VIGIL_DATA_MODE=live`.
3. Run an authorised nmap scan from Kali; confirm the alert shows in the table with the same rule ID/time as the Wazuh dashboard.
4. Click "Analyse with Ollama" on that alert; check the output separates facts from hypotheses.
