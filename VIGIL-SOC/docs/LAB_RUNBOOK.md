# VIGIL-SOC lab runbook (Dell host)

Lab network: VMware host-only VMnet1, 192.168.56.0/24, host adapter 192.168.56.1.

| Machine | IP | Role |
|---|---|---|
| Wazuh server (Ubuntu) | 192.168.56.5 | SIEM, indexer, dashboard |
| MISP (Ubuntu) | 192.168.56.6 | Threat intelligence |
| WIN11-VICTIM | 192.168.56.10 | Monitored endpoint (Sysmon + Wazuh agent) |
| Kali | 192.168.56.20 | Attacker (simulation only) |

Never write passwords or API keys in this file. They live in `.env` and in your password manager.

## 1. Start (in this order)

1. VMware Workstation: power on **Wazuh server**, then **MISP**, then **WIN11-VICTIM**. Kali only for demos.
2. Wait 3 minutes for Wazuh to finish starting.
3. Optional check (PowerShell, from the repo): `powershell -ExecutionPolicy Bypass -File scripts\lab_check.ps1`
4. Wazuh dashboard in browser: `https://192.168.56.5`. Agents summary must show **Active (1)**.

## 2. Ollama (local AI)

```powershell
ollama list
curl.exe http://localhost:11434/api/tags
```
In PowerShell use `curl.exe` (plain `curl` is a different command and shows a warning).
`ollama ps` showing an empty list is normal: the model loads only when VIGIL's AI Analyst asks for it.
If `ollama list` fails, start the Ollama app. Model: `llama3.2:3b`.

## 3. SSH tunnel to the Wazuh indexer (keep this window open)

The indexer listens only on 127.0.0.1 inside the Wazuh VM, so VIGIL reaches it through a tunnel:

```powershell
ssh -N -L 9200:127.0.0.1:9200 pari@192.168.56.5
```
It asks for the Linux password and then shows nothing. That is normal. Do not close the window.

## 4. Start VIGIL-SOC

New Command Prompt:

```cmd
cd /d E:\soc-repo\VIGIL-SOC
git pull origin main
.venv\Scripts\activate
python -m streamlit run app\app.py
```
Open `http://localhost:8501`. The green banner must say **LIVE DATA**. `.env` must have `VIGIL_DATA_MODE=live`.

## 5. Demo attack (Kali terminal)

Use a fake user name only, never a real account:

```bash
smbclient -L //192.168.56.10 -U fakeuser%wrongpass
```
Run it 5 times. In Wazuh: Threat Hunting, agent WIN11-VICTIM, rule 60122 "Logon Failure". In VIGIL: Threat Monitoring, search `4625` or `60122`, then reload alerts.

## 6. Stop

Close Streamlit (Ctrl+C), close the tunnel window, shut down VMs (Kali, Windows, MISP, then Wazuh last).

## 7. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| VIGIL shows sample data or an error banner | Tunnel is closed | Re-run step 3, then reload the page |
| Wazuh integration says not reachable | Tunnel or Wazuh VM not ready | Wait 3 minutes, check step 3 |
| Agent shows Disconnected | Windows VM off or not booted | Start WIN11-VICTIM, wait 2 minutes |
| VMs cannot ping each other | VMnet1 changed | VMware > Virtual Network Editor: VMnet1 host-only, 192.168.56.0/24 |
| Ollama not reachable | App not running | Start Ollama, run step 2 |
| MISP says Configured, not Reachable | Normal | It stays Configured until a real lookup is verified |

## 8. What to claim in a demo

Verified: Windows to Wazuh to VIGIL (read-only), failed logons from Kali, local AI hypothesis (labelled unverified).
Not verified: Wazuh-to-MISP automatic matching, Sophos, SOAR.
