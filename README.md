# 🛡️ Threat Intelligence Driven Security Operations Center (SOC)

> A hands-on, isolated SOC lab built to simulate the complete security monitoring lifecycle — from attack simulation and endpoint telemetry to detection, investigation and threat-intelligence enrichment.

---

## 📌 Project Overview

This project is a self-hosted Security Operations Center lab designed to reproduce a realistic blue-team workflow inside an isolated virtual environment.

The lab connects:

**Attack Simulation → Endpoint Telemetry → SIEM → Detection Engineering → Investigation → Threat Intelligence → Response**

The main objective is not simply to install security tools, but to demonstrate how security events are generated, collected, detected, investigated and enriched with threat intelligence.

The environment was built using VMware Workstation and isolated using a Host-Only network. A [separate Palo Alto lab](#palo-alto-firewall-lab-in-eve-ng) shows how to trace a connection through a firewall pair in EVE-NG.

---

## 🎯 Objectives

- Deploy and configure a Wazuh-based SIEM environment.
- Monitor Windows endpoint activity using Sysmon.
- Monitor Linux activity using Auditd and system logs.
- Collect and correlate endpoint security events.
- Develop detection rules mapped to MITRE ATT&CK.
- Use Sigma-style detection logic for detection engineering.
- Integrate MISP for IOC-based threat intelligence enrichment.
- Perform controlled attack simulations from Kali Linux.
- Investigate alerts using process, network and authentication telemetry.
- Perform threat-hunting exercises using collected logs.
- Document investigation and incident-response workflows.
- Maintain evidence through screenshots, logs and investigation reports.

---

## 🏗️ Lab Architecture

```text
                         ┌─────────────────────┐
                         │     Kali Linux      │
                         │   Attack Simulation │
                         │     192.168.56.20   │
                         └──────────┬──────────┘
                                    │
                              Controlled Attack
                                    │
                                    ▼
                         ┌─────────────────────┐
                         │    Windows 11       │
                         │      Victim         │
                         │   192.168.56.10     │
                         │                     │
                         │ Sysmon + Wazuh Agent│
                         └──────────┬──────────┘
                                    │
                              Telemetry
                                    │
                                    ▼
                    ┌────────────────────────────┐
                    │       Wazuh Manager        │
                    │       192.168.56.5         │
                    │                            │
                    │  Decoders + Rules + Alerts │
                    │  SIEM + Dashboard          │
                    └────────────┬───────────────┘
                                 │
                    ┌────────────┴─────────────┐
                    │                          │
                    ▼                          ▼
          ┌──────────────────┐       ┌──────────────────┐
          │    MISP Server   │       │  Wazuh Dashboard │
          │  192.168.56.6    │       │ Visualization &  │
          │                  │       │ Investigation    │
          │ Threat Intel /   │       └──────────────────┘
          │ IOC Enrichment   │
          └──────────────────┘

             ┌─────────────────────┐
             │   Ubuntu Endpoint   │
             │   192.168.56.15     │
             │ Auditd + Wazuh      │
             │ Agent               │
             └─────────────────────┘

        Network: 192.168.56.0/24
        VMware Host-Only / Isolated Lab
```

---

## Palo Alto firewall lab in EVE-NG

Two Palo Alto firewalls run in active/active high availability (HA) between the LAN router `R3` and two ISP links. This lab is separate from the VMware network and the [Sophos firewall integration](08-Sophos-Firewall-Integration.pdf).

![EVE-NG topology with R3 connected to PaloAlto1 and PaloAlto2, three links between the peers and separate ISP uplinks](06-%20SCREENSHOTS/PALO-ALTO-HA/01-eve-ng-topology.png)

<details>
<summary>Check the HA dashboard</summary>

The local firewall is active-primary and its peer is active-secondary. The dashboard shows a synchronized running configuration and all three HA links up.

![Palo Alto dashboard showing synchronized peers and green HA1, HA2 and HA3 status indicators](06-%20SCREENSHOTS/PALO-ALTO-HA/06-ha-dashboard.png)

</details>

### Tracing a ping through source NAT

The reply from `8.8.8.8` was addressed to `192.168.201.111`. Which internal host sent the ping? The firewall session ties that floating address to `10.10.50.22` through the source NAT rule `NAT_PA01`.

<details>
<summary>Compare the original and return flows in the session output</summary>

![PaloAlto1 session showing a ping from 10.10.50.22 to 8.8.8.8, the return flow to 192.168.201.111 and NAT rule NAT_PA01](06-%20SCREENSHOTS/PALO-ALTO-HA/09-icmp-session.png)

</details>

[View all nine screenshots and the HA and NAT settings](06-%20SCREENSHOTS/PALO-ALTO-HA/README.md)
