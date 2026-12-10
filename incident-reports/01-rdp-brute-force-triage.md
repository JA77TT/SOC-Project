# Incident Report 01: RDP Brute-Force Attack Detection & Alert Triage

## 📋 Executive Summary
* **Incident Title:** Unsuccessful RDP Brute-Force Attack via NTLM/NLA
* **Classification:** True Positive (Blocked / Unsuccessful Credential Attack)
* **MITRE ATT&CK Mapping:** `T1110` — Brute Force
* **Target Host:** Windows 10 Endpoint (`192.168.56.20` | Agent: `soclab-agent`)
* **Attacker Source:** Kali Linux (`192.168.56.30` | Leaked Workstation Name: `kali`)
* **Status:** Closed — No Compromise Confirmed

---

## ⏱️ Attack & Detection Timeline
1. **Credential Attack (`14:45:07`):** Attacker (`192.168.56.30`) launched an automated Hydra password-guessing attack targeting local Windows account `win10` over RDP (port `3389`).
2. **SIEM Detection (`14:45:08`):** Wazuh SIEM (`192.168.56.10`) ingested Windows Security **Event ID `4625`** (*An account failed to log on*) from `soclab-agent` and triggered alert rules `60122` (single logon failure) and `60204` (multiple logon failures).

---

## 🔍 Log Analysis & Forensic Breakdown (Event ID 4625)

Inspection of the raw JSON alert and `data.win.system.message` payload in Wazuh Threat Hunting revealed the following forensic artifacts:

| Wazuh Log Field | Extracted Value | Analyst Interpretation |
| :--- | :--- | :--- |
| `agent.name` / `agent.ip` | `soclab-agent` (`192.168.56.20`) | Targeted endpoint receiving authentication requests. |
| `data.win.system.eventID` | `4625` | Windows Security Audit code for failed logon attempts. |
| `data.win.eventdata.ipAddress` | `192.168.56.30` | Source IP address initiating the brute-force traffic. |
| `data.win.eventdata.workstationName` | `kali` | Source hostname leaked during NTLM negotiation, confirming Kali Linux origin. |
| `data.win.eventdata.targetUserName` | `win10` | Local Windows account targeted by the attacker. |
| `data.win.eventdata.logonType` | `3` (Network) | Indicates Network Level Authentication (NLA) over NTLM prior to interactive RDP session establishment. |
| `data.win.eventdata.status` / `subStatus` | `0xc000006d` / `0xc000006a` | Confirms **valid username enumeration**: account `win10` exists on the host, but the supplied password was incorrect. |

---

## 🛡️ Compromise Verification & Threat Hunting
To verify whether the attacker successfully guessed the password on a subsequent attempt, a follow-up Wazuh DQL query was executed for **Event ID `4624`** (*Successful Logon*):

```text
agent.name: "soclab-agent" AND data.win.system.eventID: "4624" AND data.win.eventdata.ipAddress: "192.168.56.30"
```

* **Result:** `0 hits` — Confirmed that no interactive or network logon succeeded from `192.168.56.30`.

---

## 🚨 Indicators of Compromise (IOCs)
* **Source IP Address:** `192.168.56.30`
* **Source Hostname (NTLM):** `kali`
* **Targeted Local Account:** `win10`
* **Targeted Service / Port:** `3389/tcp` (RDP / NLA)

---

## 🛠️ Remediation & Hardening Recommendations
1. **Enforce Account Lockout Policy:** Configure Windows Local Security Policy to temporarily lock accounts after 5 failed logon attempts to throttle automated brute-force tools.
2. **Restrict RDP Exposure:** Limit inbound port `3389` access via Windows Defender Firewall to authorized administrative IP addresses only.
3. **Enable Wazuh Active Response:** Configure Wazuh Active Response to automatically block source IPs via Windows Firewall when rule `60204` (*Multiple Windows Logon Failures*) triggers.
