# 🛡️ SOC-Project: Wazuh SIEM & Threat Detection

A home SOC lab where I simulate attacks against a Windows endpoint from Kali Linux, then detect, investigate and document them using **Wazuh SIEM** and **Sysmon**, the way an L1 SOC analyst would.

## 🏗️ Lab Architecture 

| Role | OS | IP | Purpose |
|------|----|----|---------|
| SIEM | Ubuntu Server 24.04 LTS | 192.168.56.10 | Wazuh manager, indexer, dashboard |
| Victim | Windows 10 | 192.168.56.20 | Wazuh agent + Sysmon, audit logging |
| Attacker | Kali Linux | 192.168.56.30 | Attack simulation (Nmap, Hydra) |

All VMs run on VirtualBox in an isolated host-only network. Details: [docs/01-architecture.md](docs/01-architecture.md)

## 🔍 Telemetry & Detection Stack

- **SIEM:** Wazuh
- **Endpoint telemetry:** Sysmon, Windows Audit Policy, PowerShell logging
- **Attack tools:** Kali Linux, Nmap, Hydra
- **Virtualization:** VirtualBox

## 🎯 Attack Scenarios

| # | Scenario | MITRE ATT&CK | Detection | Report |
| :--- | :--- | :--- | :--- | :--- |
| 01 | RDP Brute-Force | T1110.001 | Event ID 4625, Wazuh Rule 60122 / 60204 | [View](incident-reports/01-rdp-brute-force-triage.md) |
| 02 | RDP Password Guessing (Successful Logon) | T1110 → T1078 | Event ID 4625 → 4624 (Logon Type 10) | [View](incident-reports/02-rdp-password-guessing-successful-logon.md) |

## 📂 Repository Structure

- **`assets/`** — Wazuh Dashboard alert screenshots.
- **`docs/`** — Lab architecture, network design and log flow.
- **`incident-reports/`** — Structured SOC investigation write-ups documenting attack timeline, log analysis, IOCs, and triage findings.

## 🛠️ Skills Demonstrated

- Deploying and configuring a SIEM and endpoint agents
- Windows logging: Sysmon, Audit Policy, PowerShell logging
- Simulating attacker techniques in a controlled lab
- Alert triage, log investigation and MITRE ATT&CK mapping
- Writing incident-style reports with response recommendations

## Documentation

- [Lab architecture](docs/01-architecture.md)
- [Setup guide](docs/02-setup.md)

