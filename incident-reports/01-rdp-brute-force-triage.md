# 🚨 Incident Report 01: RDP Brute-Force Detection & Alert Triage

| Field | Detail |
| :--- | :--- |
| **Incident Type** | Credential Attack (Brute-Force) |
| **Severity** | 🟠 Medium |
| **Verdict** | True Positive — Attempted Attack, No Compromise |
| **Affected Host** | `soclab-agent` (Windows 10, `192.168.56.20`) |
| **Attacker Source** | `192.168.56.30` |

---

## 📌 Executive Summary
Wazuh SIEM raised repeated Windows logon failure alerts (Rule `60122`) against `soclab-agent`. Investigation confirmed 7 failed RDP authentication attempts within about 2 seconds from a single internal source IP against one account. No successful logon from the source was found during the incident window, so the attack was classified as an **attempted brute-force with no compromise**. The default brute-force correlation rule (`60204`) did not fire for this batch.

---

## ⏱️ Attack Timeline (UTC+8, Wazuh display time)

| Time | Event | Log Source |
| :--- | :--- | :--- |
| 2026-12-11 11:55:11.107 | First failed logon from `192.168.56.30`, triggers Rule `60122` (Event ID `4625`) | Windows Security / Wazuh |
| 2026-12-11 11:55:11 – 11:55:13 | 7 failed logon attempts in total, Rule `60122` fired for each | Windows Security / Wazuh |
| 2026-12-11 11:55:13.187 | Last failed logon recorded (Event ID `4625`) | Windows Security |

---

## 🔍 Detection & Log Analysis

### Alerts Triggered

| Rule ID | Description | Meaning |
| :--- | :--- | :--- |
| `60122` | Logon failure | Fires on each individual failed logon (x7) |

![Wazuh alerts](../docs/01-wazuh-alerts.png)

### Key Fields from Event ID 4625

| Field | Value | Analysis |
| :--- | :--- | :--- |
| `data.win.eventdata.ipAddress` | `192.168.56.30` | Single source IP for all failures |
| `data.win.eventdata.workstationName` | `kali` | Attacker hostname, not a known asset |
| `data.win.eventdata.targetUserName` | `Win10` | Account being targeted |
| `data.win.eventdata.logonType` | `3` | Network logon, caused by RDP with NLA |
| `data.win.eventdata.subStatus` | `0xc000006a` | Valid username, wrong password |
| Total failed attempts | 7 | Within about 2 seconds |

![Event 4625 details](../docs/01-event-4625-details.png)

### DQL Queries Used

All failed logons from the suspicious source:
```
data.win.system.eventID:4625 and data.win.eventdata.ipAddress:192.168.56.30
```

Compromise check, any successful logon from the same source:
```
data.win.system.eventID:4624 and data.win.eventdata.ipAddress:192.168.56.30
```

---

## 🧠 Triage Findings

1. **Volume and timing:** 7 failed logons within about 2 seconds from one IP is not normal user behavior.
2. **Account enumeration:** Sub Status `0xc000006a` shows the username **exists** and only the password was wrong.
3. **Source:** `192.168.56.30` with workstation name `kali` is not an authorized host.
4. **Correlation rule did not fire:** Rule `60204` (multiple Windows logon failures) did not trigger for this batch. The incident was identified by manually correlating the individual `60122` alerts.
5. **Compromise check:** no Event ID `4624` from `192.168.56.30` during the incident window.
6. **Verdict:** **True Positive.** Brute-force attempt confirmed, no successful compromise at this stage.

---

## 🎯 MITRE ATT&CK Mapping

| Tactic | Technique | Evidence |
| :--- | :--- | :--- |
| Credential Access | T1110.001 — Password Guessing | 7 failed Event ID `4625` from one source, Rule `60122` |

---

## 🚩 Indicators of Compromise (IOCs)

| Type | Value |
| :--- | :--- |
| Source IP | `192.168.56.30` |
| Workstation Name | `kali` |
| Targeted Account | `Win10` |
| Target Service | RDP (TCP 3389) |

---

## 🛡️ Response & Recommendations

**Containment:**
- Block `192.168.56.30` at the firewall
- Notify the account owner; reset the password as a precaution since the username is confirmed valid

**Monitoring:**
- Keep watching for Event ID `4624` from the same source. A later success means compromise (see Report 02)

**Detection Engineering:**
- Correlation Rule `60204` exists in the ruleset but did not trigger for 7 attempts. Its threshold is TODO (`frequency` / `timeframe` from the Wazuh Rules page), so a low-and-fast attack below that threshold stays at low-severity alerts only
- Consider a custom rule based on `60122` with a lower threshold (e.g. same source IP, 5+ failures in 60 seconds) to raise a higher-severity alert earlier

**Prevention:**
- Enforce an account lockout policy
- Enforce strong passwords and MFA for remote access
- Restrict RDP exposure (VPN / RD Gateway / allowlisted IPs only)

---

## 📝 Lessons Learned
- Individual failure alerts (Rule `60122`) are low severity and easy to miss in high-volume environments.
- A correlation rule only helps if the attack crosses its threshold. Always check manually, and don't rely on the rule firing.
- Sub Status codes tell you more than the event ID alone: `0xc000006a` (wrong password) means the account exists, while `0xc0000064` would mean the username does not exist.
- A brute-force alert is not closed until you verify there is no follow-up `4624` from the same source.
