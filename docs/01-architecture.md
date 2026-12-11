# 🏗️ Lab Architecture

![Network Topology](../assets/network-topology.png)

## Host Machine

| Component | Specification |
| :--- | :--- |
| CPU | Intel Core i5 10th Gen |
| RAM | 24GB |
| Hypervisor | Oracle VirtualBox |

---

## Virtual Machines

| Hostname | Role | Operating System | IP Address |
| :--- | :--- | :--- | :--- |
| `soclab` | SIEM & Central Manager | Ubuntu Server 24.04 LTS | `192.168.56.10` |
| `soclab-agent` | Victim / Endpoint | Windows 10 | `192.168.56.20` |
| `kali` | Attacker / Red Team | Kali Linux | `192.168.56.30` |

---

## Network Design

Each VM uses two network adapters:

| Adapter | Network | Purpose |
| :--- | :--- | :--- |
| **Adapter 1: Host-Only** | `192.168.56.0/24` | Isolated lab network for attack traffic and log forwarding |
| **Adapter 2: NAT** | VirtualBox NAT | Internet access for updates and package installation only |

All attack simulation happens inside the host-only network, so no malicious traffic reaches the home network or the internet.

### Key Ports

| Port | Protocol | Service | Direction |
| :--- | :--- | :--- | :--- |
| `1514` | TCP | Wazuh agent event forwarding | `soclab-agent` → `soclab` |
| `1515` | TCP | Wazuh agent enrollment | `soclab-agent` → `soclab` |
| `443` | TCP | Wazuh Dashboard (HTTPS) | Host browser → `soclab` |
| `3389` | TCP | RDP (attack target) | `kali` → `soclab-agent` |

---

## Log Flow

```
┌──────────────┐   Attack (RDP)   ┌──────────────────┐   Events (1514)   ┌──────────────────┐
│     kali     │ ───────────────▶ │   soclab-agent   │ ────────────────▶ │      soclab      │
│ 192.168.56.30│                  │  192.168.56.20   │                   │  192.168.56.10   │
└──────────────┘                  │ Sysmon           │                   │ Wazuh Manager    │
                                  │ Security Audit   │                   │ Wazuh Indexer    │
                                  │ PowerShell 4104  │                   │ Wazuh Dashboard  │
                                  │ Wazuh Agent      │                   └──────────────────┘
                                  └──────────────────┘
```

1. The attacker launches activity from `kali` against `soclab-agent`.
2. Windows records it through Sysmon, Security Audit Policy and PowerShell Script Block Logging.
3. The Wazuh agent forwards the events to the Wazuh Manager over TCP `1514`.
4. The Wazuh Manager decodes the events and matches them against detection rules.
5. Alerts are stored in the Wazuh Indexer and investigated through the Wazuh Dashboard.

---

## Design Decisions

- **Host-only isolation:** keeps attack traffic contained inside the lab.
- **Dual adapters (Host-Only + NAT):** separates lab traffic from internet access, so VMs can still update without exposing the lab network.
- **Static IPs:** makes log analysis consistent, because each IP always maps to the same role (attacker, victim, SIEM).
- **Layered endpoint logging:** Sysmon, Security Audit Policy and PowerShell logging overlap to reduce blind spots on the Windows endpoint.
