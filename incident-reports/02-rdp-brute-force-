# 🚨 Incident Report 02: RDP Password Guessing Leading to Successful Logon

| Field | Detail |
| :--- | :--- |
| **Incident Type** | Credential Attack → Account Compromise |
| **Severity** | 🔴 High |
| **Verdict** | True Positive — Confirmed Compromise |
| **Affected Host** | `soclab-agent` (Windows 10, `192.168.56.20`) |
| **Attacker Source** | `192.168.56.30` (Kali Linux) |
| **Related Report** | [01 - RDP Brute-Force Detection & Alert Triage](01-rdp-brute-force-triage.md) |

---

## 📌 Executive Summary
Following the brute-force activity documented in Report 01, the attacker continued password guessing against the RDP service and successfully authenticated with a valid credential. The Wazuh SIEM recorded a sequence of failed logons (Event ID `4625`) followed by a successful logon (Event ID `4624`) from the same source IP, confirming that the account was compromised and an interactive RDP session was established.

---

## ⏱️ Attack Timeline

| Time | Event | Log Source |
| :--- | :--- | :--- |
| TODO | First failed logon from `192.168.56.30` (Event ID `4625`) | Windows Security |
| TODO | Brute-force correlation alert triggered (Rule `60204`) | Wazuh |
| TODO | Last failed logon recorded (Event ID `4625`) | Windows Security |
| TODO | Successful network authentication (Event ID `4624`, Logon Type 3) | Windows Security |
| TODO | Interactive RDP session established (Event ID `4624`, Logon Type 10) | Windows Security |

---

## 🔍 Detection & Log Analysis (Blue Team)

### Phase 1: Failed Logons
Repeated Event ID `4625` alerts triggered Wazuh Rule `60122` (logon failure) and correlation Rule `60204` (multiple logon failures), identical to the pattern in Report 01.

### Phase 2: Successful Logon
Immediately after the failures, Event ID `4624` (An account was successfully logged on) appeared from the **same source IP**.

![Wazuh 4624 alert](../assets/02-wazuh-4624-alert.png)

**Key fields from the 4624 event:**

| Field | Value | Analysis |
| :--- | :--- | :--- |
| `data.win.eventdata.ipAddress` | `192.168.56.30` | Same IP as the failed attempts |
| `data.win.eventdata.workstationName` | `kali` | Attacker hostname, not a corporate asset |
| `data.win.eventdata.targetUserName` | TODO | Compromised account |
| `data.win.eventdata.logonType` | TODO (3 / 10) | 3 = NLA authentication, 10 = interactive RDP session |
| `data.win.eventdata.authenticationPackageName` | TODO | e.g. NTLM |
| Wazuh Rule ID | TODO | Successful logon rule |

### DQL Queries Used

Failed attempts from the attacker:
```
data.win.system.eventID:4625 and data.win.eventdata.ipAddress:192.168.56.30
```

Successful logon from the same source (compromise check):
```
data.win.system.eventID:4624 and data.win.eventdata.ipAddress:192.168.56.30
```

---

## 🧠 Triage Findings

1. **Pattern:** many `4625` → one `4624` from the same IP and same account within a short window. This is the classic signature of a **successful brute-force / password guessing attack**.
2. **Source:** `192.168.56.30` with workstation name `kali` is not a known or authorized host.
3. **Session:** Logon Type 10 confirms the attacker obtained an **interactive desktop session**, not just a valid credential.
4. **Verdict:** **True Positive.** The account is compromised and requires immediate containment.

---

## 🎯 MITRE ATT&CK Mapping

| Tactic | Technique | Evidence |
| :--- | :--- | :--- |
| Credential Access | T1110.001 — Password Guessing | Repeated Event ID `4625` |
| Initial Access / Persistence | T1078 — Valid Accounts | Event ID `4624` with guessed credential |
| Lateral Movement | T1021.001 — Remote Desktop Protocol | Logon Type 10 RDP session |

---

## 🚩 Indicators of Compromise (IOCs)

| Type | Value |
| :--- | :--- |
| Source IP | `192.168.56.30` |
| Workstation Name | `kali` |
| Compromised Account | TODO |
| Target Service | RDP (TCP 3389) |

---

## 🛡️ Response & Recommendations

**Containment (immediate):**
- Terminate the active RDP session and disable the compromised account
- Block `192.168.56.30` at the firewall
- Reset the account password

**Scoping:**
- Review post-logon activity from the compromised account: process creation (Sysmon Event ID `1`), network connections (Sysmon Event ID `3`), and PowerShell activity (Event ID `4104`)
- Check whether the same credential is reused on other hosts

**Prevention:**
- Enforce an account lockout policy to stop unlimited password guessing
- Enforce strong passwords and MFA for remote access
- Restrict RDP exposure (VPN / RD Gateway / allowlisted IPs only)

---

## 📝 Lessons Learned
- A `4625` alert alone means an **attempt**. A `4625` → `4624` sequence from the same source means a **compromise**. Always check for a follow-up success after brute-force alerts.
- Logon Type matters. Type 3 shows authentication only; Type 10 confirms an interactive session.
