# Palo Alto active/active HA and source NAT

[Back to the SOC README](../../README.md#palo-alto-firewall-lab-in-eve-ng)

The [EVE-NG topology](01-eve-ng-topology.png) shows two paths from the LAN through router `R3`. Each firewall connects to R3 on `ethernet1/1` and to its ISP on `ethernet1/4`. Three dedicated links connect the peers.

## HA pair and peer links

The [HA pair settings](02-ha-pair-settings.png) identify PaloAlto1 as device `0` in group `10`, with active/active mode and configuration synchronization enabled. The [HA communications screen](03-ha-links.png) maps the three links to their interfaces.

| Link | Purpose | PaloAlto1 interface | PaloAlto1 address | PaloAlto2 address |
| --- | --- | --- | --- | --- |
| HA1 | Peer control | `ethernet1/2` | `10.10.20.1` | `10.10.20.2` |
| HA2 | Session synchronization | `ethernet1/3` | `10.10.30.1` | `10.10.30.2` |
| HA3 | Packet forwarding | `ethernet1/5` | — | — |

The [HA dashboard](06-ha-dashboard.png) shows PaloAlto1 as active-primary, its peer as active-secondary, and the running configuration as synchronized. HA1, HA2 and HA3 were all up at capture time.

## Floating addresses and NAT rules

Compare the [floating address list](04-floating-addresses.png) with the [source NAT rules](07-source-nat-rules.png). The outside address in each row matches the translation configured for that device.

| HA device binding | Inside floating IP | Outside floating IP | Source NAT rule | Hits at capture |
| --- | --- | --- | --- | ---: |
| `0` | `10.10.50.11` | `192.168.201.111` | `NAT_PA01` | 101 |
| `1` | `10.10.50.12` | `192.168.201.112` | `NAT_PA02` | 43 |

For `192.168.201.111`, the [floating IP settings](05-floating-ip-priorities.png) show priorities of `0` for device 0 and `1` for device 1. Link-down failover is enabled. The [Translated Packet tab](08-translated-packet.png) shows Dynamic IP and Port translation using this floating IP on `ethernet1/4`.

## Reading the session

In the [PaloAlto1 session output](09-icmp-session.png), compare the two directions of the same ping.

| Session field | Value | What it identifies |
| --- | --- | --- |
| `c2s flow` | `10.10.50.22` → `8.8.8.8` | The inside host and its destination |
| `s2c flow` | `8.8.8.8` → `192.168.201.111` | The return traffic addressed to the floating IP |
| `rule` | `LAN-WAN` | The security policy that matched the session |
| `nat-rule` | `NAT_PA01(vsys1)` | The source NAT rule that supplied the outside address |

The session links the outside address to a specific internal host for this ping. The captures show the configured failover settings and the state of both peers. They do not demonstrate a failover event or log delivery to Wazuh.
