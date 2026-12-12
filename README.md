# 🛡️ SOC-Project: Wazuh SIEM & Threat Detection

A home SOC lab where I simulate attacks against a Windows endpoint from Kali Linux, then detect, investigate and document them using **Wazuh SIEM** and **Sysmon**, the way an L1 SOC analyst would.

## 🏗️ Lab Architecture 

| Role | OS | IP | Purpose |
|------|----|----|---------|
| SIEM | Ubuntu Server 24.04 LTS | 192.168.56.10 | Wazuh manager, indexer, dashboard |
| Victim | Windows 10 | 192.168.56.20 | Wazuh agent + Sysmon, audit logging |
| Attacker | Kali Linux | 192.168.56.30 | Attack simulation (Nmap, Hydra) |

All VMs run on VirtualBox in an isolated host-only network. Details: [docs/01-architecture.md](docs/00-architecture.md)

## 🔍 Telemetry & Detection Stack

- **SIEM:** Wazuh
- **Endpoint telemetry:** Sysmon, Windows Audit Policy, PowerShell logging
- **Attack tools:** Kali Linux, Nmap, Hydra
- **Virtualization:** VirtualBox

## 🎯 Attack Scenarios

| # | Scenario | MITRE ATT&CK | Detection | Attack Sim | Incident Report |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 01 | RDP Brute-Force | T1110.001 | Rule 60122 | [View](attack-simulations/01-rdp-brute-force.md) | [View](incident-reports/01-rdp-brute-force-triage.md) |
| 02 | RDP Password Guessing (Successful Logon) | T1110.001 → T1078 | Rule 92657 / 92653 | [View](attack-simulations/02-rdp-password-guessing.md) | [View](incident-reports/02-rdp-password-guessing-successful-logon.md) |
| 03 | Reverse Shell Execution (Metasploit/Meterpreter) | T1105 / T1059 / T1071 | Rule 92207 | [View](attack-simulations/03-reverse-shell-execution.md) | [View](incident-reports/03-reverse-shell-execution.md) |

## 📂 Repository Structure

- **`docs/`** — Lab architecture, network design, log flow and Wazuh Dashboard alert screenshots.
- **`attack-simulations/`** — Red Team write-ups: attacker commands and raw output for each scenario.
- **`incident-reports/`** — Blue Team write-ups: detection, triage, IOCs and response for each scenario.

## 🛠️ Skills Demonstrated

- Deploying and configuring a SIEM and endpoint agents
- Windows logging: Sysmon, Audit Policy, PowerShell logging
- Simulating attacker techniques in a controlled lab
- Alert triage, log investigation and MITRE ATT&CK mapping
- Writing incident-style reports with response recommendations

