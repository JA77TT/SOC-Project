# 🚨 Incident Report 04: Reverse Shell Execution via Dropped Executable

| Field | Detail |
| :--- | :--- |
| **Incident Type** | Malicious File Execution → Command and Control |
| **Severity** | 🔴 High |
| **Verdict** | True Positive — File Drop Confirmed; C2 Connection Unconfirmed in Logs |
| **Date** | 13/12/2026 |
| **Analyst** | Muhammad Izzat Emir (Tier 1 SOC) |
| **Affected Host** | `soclab-agent` (Windows 10, `192.168.56.20`) |
| **Attacker Source** | `192.168.56.30` (Kali Linux) |

---

## 📌 Executive Summary
A PowerShell `Invoke-WebRequest` on `soclab-agent` downloaded an executable (`meterpreter.exe`) into the `C:\Users\Public` folder. Wazuh detected this with a high-severity alert (Rule `92207`, level 12). The file was then executed, establishing a Meterpreter reverse shell to the attacker. No alert was found in this investigation confirming detection of the outbound reverse-shell network connection itself.

---

## ⏱️ Timeline (UTC+8)

| Time | Event | Source |
| :--- | :--- | :--- |
| 01:28:46 | `GET /meterpreter.exe` request to Kali's HTTP server | Attacker HTTP server log |
| 01:28:48.701 | **Executable dropped in `C:\Users\Public`** (Rule `92207`, level 12) | Wazuh |
| 01:29:55 | Meterpreter reverse-TCP session established (`192.168.56.30:4444 → 192.168.56.20:50109`) | Metasploit |
| ~01:30 | Session closed ("Reason: Died") | Metasploit |

---

## 🔍 Detection & Log Analysis

### Primary Alert

| Rule ID | Description | Level | MITRE Mapping |
| :--- | :--- | :--- | :--- |
| **92207** | Executable file dropped in Users\Public folder | 12 | Ingress Tool Transfer, Command and Control |

![Executable dropped alert](../docs/04-wazuh-92207-alert.png)

This is the headline detection: an unsigned executable appearing in a non-standard, world-writable location (`C:\Users\Public`) immediately after an HTTP download, correctly flagged at high severity.

### Alerts Reviewed and Excluded as Noise

During triage, several other alerts appeared in the same time window. These were reviewed and assessed as **unrelated background noise**, not evidence of this attack:

| Rule ID | Description | Why excluded |
| :--- | :--- | :--- |
| 92219 | Possible DLL search order hijack (x8, 01:27:43) | Path is `C:\Windows\SoftwareDistribution\Download`, a Windows Update folder; fired before the payload was even downloaded |
| 19009, 19005 | CIS benchmark / SCA scan results | Routine scheduled Wazuh configuration assessment, unrelated to this activity |
| 60642 | Software protection service scheduled successfully | Routine Windows service noise, recurs throughout the day |

### Open Question — Not Yet Confirmed

| Rule ID | Description | Status |
| :--- | :--- | :--- |
| 92217 | Executable dropped in Windows root folder (01:30:10.615) | Relation to this incident not confirmed — TODO: check if this corresponds to a Meterpreter action (e.g. file write during `sysinfo`/`uid`) or is unrelated |

**Detection gap identified:** no Wazuh/Sysmon alert was found confirming the outbound reverse-shell connection itself (expected as Sysmon Event ID `3`, destination port `4444`). The file drop was detected; the live C2 channel was not. Query used to check:
```
data.win.system.eventID:3 and data.win.eventdata.destinationPort:4444
```
<!-- TODO: confirm whether this query returns any results before finalizing the "gap" wording -->

---

## 🧠 Triage Findings

1. **File drop confirmed:** an executable delivered via HTTP and dropped into `C:\Users\Public` triggered a high-severity alert (`92207`) — correct detection of Ingress Tool Transfer.
2. **Noise filtering required:** several unrelated low/medium-severity alerts fired in the same window from scheduled scans and legitimate Windows Update activity. An analyst must correlate timestamps carefully to avoid false attribution.
3. **Possible gap:** the live reverse-shell connection to `192.168.56.30:4444` does not appear to have a dedicated alert, meaning an analyst who only watches for file-drop alerts could still miss an active C2 session if the file drop alert is missed or suppressed.

---

## 🎯 MITRE ATT&CK Mapping

| Tactic | Technique | Evidence |
| :--- | :--- | :--- |
| Command and Control | T1105 — Ingress Tool Transfer | Rule `92207`, file dropped in `Users\Public` |
| Execution | T1059 — Command and Scripting Interpreter | PowerShell used to download and run the payload |
| Command and Control | T1071 — Application Layer Protocol | Meterpreter reverse-TCP session (connection itself not directly alerted) |

---

## 🚩 Indicators of Compromise (IOCs)

| Type | Value |
| :--- | :--- |
| Dropped File Path | `C:\Users\Public\meterpreter.exe` |
| C2 Server | `192.168.56.30:4444` |
| Delivery Method | HTTP download via PowerShell `Invoke-WebRequest` from `http://192.168.56.30:8080/` |

---

## 🛡️ Response & Recommendations

**Containment:**
- Isolate `soclab-agent` from the network
- Kill any process running `meterpreter.exe`; delete the file
- Block `192.168.56.30` at the firewall, including outbound port `4444`

**Detection Engineering:**
- Add/verify a Sysmon-based correlation rule for outbound connections to uncommon high ports (e.g. `4444`) to close the C2 detection gap noted above
- Consider alerting on PowerShell `Invoke-WebRequest`/`Invoke-Expression` usage (Event ID `4104`) as an earlier-stage detection, before the file even lands on disk

**Prevention:**
- Restrict execution from `C:\Users\Public` via Software Restriction Policies / AppLocker
- Restrict outbound traffic from endpoints to only required destinations (default-deny egress)

---

## 📝 Lessons Learned
- A single high-severity alert (`92207`) can be the clearest signal in a noisy window — don't let lower-severity routine alerts around it dilute the triage.
- Always timestamp-correlate alerts against the actual attack timeline; alerts that pre-date the delivery step are very likely unrelated.
- Detecting the delivery (file drop) is not the same as detecting the live connection (C2). Both should ideally have coverage.
