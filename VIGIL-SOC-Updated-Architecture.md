# VIGIL-SOC Updated Architecture

![VIGIL-SOC Updated Architecture](VIGIL-SOC-Updated-Architecture.png)

## Existing / documented lab foundation
- Kali Linux: controlled attack simulation source; not a Wazuh log-forwarding agent.
- Windows endpoint: Sysmon, Windows Event Logs and Wazuh agent.
- Wazuh SIEM: manager, decoders, rules, alert correlation, indexer and dashboard.
- Linux endpoint: optional documented telemetry source (Auditd/syslog + Wazuh agent).
- Sophos: perimeter syslog sensor, only when correctly placed in the traffic path and verified.

## New VIGIL-SOC product layer
- Runs on the host Windows laptop, separate from the VMs.
- Streamlit interface and Python backend.
- Ollama local model provides alert explanations and investigation suggestions.
- Connects to Wazuh through authenticated, read-only API/indexer access.
- Analyst approval remains mandatory for containment or response actions.

## Threat intelligence
MISP remains a separate VM/service. Its VM and Wazuh integration require repair and end-to-end verification. IOC lookup covers IP addresses, domains and hashes when eligible data is available.

## Correct event flow
1. Kali generates controlled test traffic.
2. Windows and Linux agents independently send telemetry to Wazuh Manager over TCP 1514.
3. Sophos forwards syslog to Wazuh on UDP 5514 only after listener, decoder and rules are verified.
4. Wazuh alerts are read by VIGIL-SOC; Ollama analyzes alert context but does not replace Wazuh detection.
5. MISP enrichment is a separate IOC lookup path and must be validated before claiming it is live.

## Status
- Existing/documented: core Kali, Windows/Sysmon and Wazuh lab.
- To implement: VIGIL-SOC app, Wazuh connector and Ollama integration.
- Needs repair/verification: MISP VM and Wazuh–MISP enrichment.
- Verify on home Dell: live VM IPs, host-only/NAT routing, Sophos path and telemetry.
