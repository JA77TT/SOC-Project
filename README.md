# SOC Home Lab: Attack Simulation & Detection with Wazuh

A home SOC lab where I simulate attacks against a Windows endpoint from Kali Linux, then detect, investigate and document them using **Wazuh SIEM** and **Sysmon**, the way an L1 SOC analyst would.

## Lab Architecture

![Lab architecture](images/architecture.png)

| Role | OS | IP | Purpose |
|------|----|----|---------|
| SIEM | Ubuntu Server 24.04 LTS | 192.168.56.10 | Wazuh manager, indexer, dashboard |
| Victim | Windows 10 | 192.168.56.20 | Wazuh agent + Sysmon, audit logging |
| Attacker | Kali Linux | 192.168.56.30 | Attack simulation (Nmap, Hydra) |

All VMs run on VirtualBox in an isolated host-only network. Details: [docs/01-architecture.md](docs/01-architecture.md)

## Tools Used

- **SIEM:** Wazuh
- **Endpoint telemetry:** Sysmon, Windows Audit Policy, PowerShell logging
- **Attack tools:** Kali Linux, Nmap, Hydra
- **Virtualization:** VirtualBox

## Attack Scenarios

| # | Scenario | MITRE ATT&CK | Key Detection | Writeup |
|---|----------|--------------|---------------|---------|
| 1 | RDP brute-force | T1110.001 | Event ID 4625, rule 60122 / 60204 | [Read](incident-reports/01-rdp-brute-force-triage.md) |
| 2 | RDP password guessing (successful login) | T1110 → T1078 | Event ID 4624 | 
| 3 | RDP session disconnect | — | Event ID 4634, rule 60137 | Coming soon |
| 4 | Reverse shell execution | T1204 / T1059 | Sysmon Event ID 1 | Coming soon |
| 5 | Outbound C2 via netcat | T1095 | Sysmon Event ID 3 | Coming soon |

## Skills Demonstrated

- Deploying and configuring a SIEM and endpoint agents
- Windows logging: Sysmon, Audit Policy, PowerShell logging
- Simulating attacker techniques in a controlled lab
- Alert triage, log investigation and MITRE ATT&CK mapping
- Writing incident-style reports with response recommendations

## Documentation

- [Lab architecture](docs/01-architecture.md)
- [Setup guide](docs/02-setup.md)

