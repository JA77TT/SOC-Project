# 🚨 Incident Report 01: RDP Brute-Force Detection & Alert Triage

| Field | Detail |
| :--- | :--- |
| **Incident Type** | Credential Attack (Brute-Force) |
| **Severity** | 🟠 Medium |
| **Verdict** | True Positive — Attempted Attack, No Compromise |
| **Date** | 11/12/2026 |
| **Analyst** | Muhammad Izzat Emir (Tier 1 SOC) |
| **Affected Host** | `soclab-agent` (Windows 10, `192.168.56.20`) |
| **Attacker Source** | `192.168.56.30` |
| **Related Report** | [02 - RDP Password Guessing Leading to Successful Logon](02-rdp-password-guessing-successful-logon.md) |

---

## 📌 Executive Summary
Wazuh SIEM raised multiple Windows logon failure alerts against `soclab-agent`, followed by a brute-force correlation alert. Investigation confirmed a high volume of failed RDP authentication attempts from a single internal source IP against one account. No successful logon from the source was found during the incident window, so the attack was classified as an **attempted brute-force with no compromise**.

---

## ⏱️ Attack Timeline

| Time | Event | Log Source |
| :--- | :--- | :--- |
| TODO | First failed logon from `192.168.56.30` (Event ID `4625`) | Windows Security |
| TODO | Individual logon failure alerts triggered (Rule `60122`) | Wazuh |
| TODO | Brute-force correlation alert triggered (Rule `60204`) | Wazuh |
| TODO | Last failed logon recorded (Event ID `4625`) | Windows Security |

---

## 🔍 Detection & Log Analysis

### Alerts Triggered

| Rule ID | Description | Meaning |
| :--- | :--- | :--- |
| `60122` | Logon failure | Fires on each individual failed logon |
| `60204` | Multiple Windows logon failures | Correlation rule: many failures in a short time = brute-force |

![Wazuh brute-force alerts](../assets/01-wazuh-alerts.png)

### Key Fields from Event ID 4625

| Field | Value | Analysis |
| :--- | :--- | :--- |
| `data.win.eventdata.ipAddress` | `192.168.56.30` | Single source IP for all failures |
| `data.win.eventdata.workstationName` | `kali` | Attacker hostname, not a known asset |
| `data.win.eventdata.targetUserName` | TODO | Account being targeted |
| `data.win.eventdata.logonType` | `3` | Network logon, caused by RDP with NLA |
| `data.win.eventdata.subStatus` | `0xc000006a` | Valid username, wrong password |
| Total failed attempts | TODO | High volume within a short window |

![Event 4625 details](../assets/01-event-4625-details.png)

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

1. **Volume and timing:** many `4625` events within seconds from one IP is not normal user behavior.
2. **Account enumeration:** Sub Status `0xc000006a` shows the username **exists** and only the password was wrong, so the attacker has a valid target account.
3. **Source:** `192.168.56.30` with workstation name `kali` is not an authorized host.
4. **Compromise check:** no Event ID `4624` from `192.168.56.30` during the incident window.
5. **Verdict:** **True Positive.** Brute-force attack confirmed, no successful compromise at this stage.

---

## 🎯 MITRE ATT&CK Mapping

| Tactic | Technique | Evidence |
| :--- | :--- | :--- |
| Credential Access | T1110.001 — Password Guessing | Repeated Event ID `4625`, Rule `60204` |

---

## 🚩 Indicators of Compromise (IOCs)

| Type | Value |
| :--- | :--- |
| Source IP | `192.168.56.30` |
| Workstation Name | `kali` |
| Targeted Account | TODO |
| Target Service | RDP (TCP 3389) |

---

## 🛡️ Response & Recommendations

**Containment:**
- Block `192.168.56.30` at the firewall
- Notify the account owner; reset the password as a precaution since the username is confirmed valid

**Monitoring:**
- Keep watching for Event ID `4624` from the same source. A later success means compromise (see Report 02)

**Prevention:**
- Enforce an account lockout policy
- Enforce strong passwords and MFA for remote access
- Restrict RDP exposure (VPN / RD Gateway / allowlisted IPs only)

---

## 📝 Lessons Learned
- Single failures (Rule `60122`) are noisy; the correlation rule (`60204`) is what makes the alert actionable.
- Sub Status codes tell you more than the event ID alone: `0xc000006a` (wrong password) means the account exists, while `0xc0000064` would mean the username does not exist.
- A brute-force alert is not closed until you verify there is no follow-up `4624` from the same source.
