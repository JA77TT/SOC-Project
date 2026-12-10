# 🛡️ SOC-Project: Wazuh SIEM & Threat Detection

## 📌 Project Overview
This repository documents the design, deployment, and operational testing of an end-to-end **Security Operations Center (SOC) Homelab**. Built within an isolated virtual network (`192.168.56.0/24`), this environment simulates adversary credential attacks (Red Team) alongside host-based telemetry collection and structured incident triage (Blue Team).

---

## 🏗️ Lab Architecture & Network Topology
![Network Topology](assets/network-topology.png)

### Infrastructure & Virtual Machines
Hosted on **Oracle VirtualBox** (Host Specs: Intel Core i5 10th Gen, 24GB RAM):

| Role | Operating System | IP Address | Key Components & Telemetry |
| :--- | :--- | :--- | :--- |
| **SIEM & Central Manager** | Ubuntu Server | `192.168.56.10` | Wazuh Manager, Wazuh Indexer, Wazuh Dashboard |
| **Victim / Endpoint** | Windows 10 | `192.168.56.20` | Wazuh Agent (`soclab-agent`), Sysmon, Windows Security Audit Policy, PowerShell Script Block Logging (Event ID 4104) |
| **Attacker / Red Team** | Kali Linux | `192.168.56.30` | Hydra, xfreerdp |

---

## 🔍 Telemetry & Detection Stack
To eliminate endpoint blind spots, logging is configured across three overlapping layers on the Windows 10 target:
1. **Sysmon (`Microsoft-Windows-Sysmon/Operational`):** Captures deep kernel-level telemetry including process creation with command-line arguments and hashes (Event ID 1), network connections (Event ID 3), registry modifications (Event ID 13), and DNS queries (Event ID 22).
2. **Windows Security Audit Policy:** Tracks authentication events including successful/failed logons (Event ID 4624 / 4625) and account management changes (`Success and Failure`) to detect brute-force attempts over RDP/SMB.
3. **PowerShell Script Block Logging (Event ID 4104):** Records the full deobfuscated content of PowerShell scripts executed in memory.

---

## 📂 Repository Structure & Incident Reports

- **`assets/`** — Network topology diagram and Wazuh Dashboard alert screenshots.
- **`configurations/`** — Agent configuration snippets (`ossec.conf`) and PowerShell scripts used to enable advanced Windows audit policies.
- **`detection-rules/`** — Directory reserved for custom Wazuh XML rules (`local_rules.xml`) mapped to the **MITRE ATT&CK** framework *(Planned)*.
- **`incident-reports/`** — Structured SOC investigation write-up documenting attack timeline, log analysis, IOCs, and triage findings:
  - [01 - RDP Brute-Force Detection & Alert Triage (Event ID 4625)](incident-reports/01-rdp-brute-force-triage.md)

---

## 🛠️ Key SOC Skills Demonstrated
- **SIEM Deployment & Log Ingestion:** Configuring centralized log collection, agent enrollment (`soclab-agent`), and multi-layered Windows telemetry forwarding in Wazuh.
- **Alert Triage & Log Forensics:** Analyzing JSON payloads and Windows Security logs (Event ID `4625`), interpreting `Logon Type 3` (NTLM/NLA) and `Sub Status` codes (`0xc000006a`) to identify valid account enumeration.
- **Threat Hunting & Compromise Verification:** Writing Wazuh Dashboard Query Language (DQL) filters to correlate failed logon attempts and verify the absence of successful breaches (Event ID `4624`).
- **IOC Extraction & Case Documentation:** Extracting attacker source IPs (`192.168.56.30`) and leaked NTLM workstation hostnames (`kali`) into structured Tier 1 triage notes.

---

