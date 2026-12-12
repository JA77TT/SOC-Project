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
Following repeated failed RDP logons (Rule `60122`), Wazuh detected a successful NTLM authentication (Rule `92657`) and, shortly after, confirmed the establishment of an interactive Remote Desktop session (Rule `92653`) using the `Administrator` account. This confirms that the targeted account was compromised and the attacker obtained interactive desktop access.

---

## ⏱️ Attack Timeline (UTC+8, Wazuh display time)

| Time | Event | Rule ID |
| :--- | :--- | :--- |
| ~01:00 – 01:03 | Repeated failed RDP logons (Hydra password guessing) | 60122 |
| 01:03:44.5 | Successful NTLM authentication detected | 92657 |
| 01:03:46 – 01:03:59 | Special privileges assigned to new logon / local logon steps (session setup) | 67028, 67022 |
| 01:03:59.6 | Interactive RDP session established — `WORKGROUP\Administrator` logged in via Remote Desktop Connection | 92653 |
| 01:04:05 – 01:04:14 | Session logged off and reconnected 4 times in ~10 seconds | 67023 |

---

## 🔍 Detection & Log Analysis

### Alerts Triggered

| Rule ID | Description | Meaning |
| :--- | :--- | :--- |
| 60122 | Logon Failure — Unknown user or bad password | Each failed guess during the brute-force phase |
| **92657** | Successful Remote Logon Detected (NTLM) | Authentication succeeded — the attacker's credential is valid |
| 67028 | Special privileges assigned to new logon | Fired because `Administrator` holds elevated privileges |
| 67022 | Non network or service local logon | Part of session setup following authentication |
| **92653** | User: `WORKGROUP\Administrator` logged using Remote Desktop Connection | Confirms an **interactive RDP session** was actually established, not just authentication |
| 67023 | Non service account logged off | Session disconnected/reconnected repeatedly after establishment |

![Wazuh alert sequence](../docs/02-wazuh-alert-sequence.png)

### Key Observation
Rule `92657` and `92653` are **not the same event**: `92657` confirms the credential was accepted (authentication), while `92653` confirms an actual interactive desktop session was opened. Both firing in sequence, from the same source IP within ~15 seconds of the brute-force alerts, is a strong indicator of real compromise rather than a false positive.

### DQL Queries Used

Successful logon events from the attacker's source IP:
```
rule.id:92657 or rule.id:92653
```

Correlate with preceding failures:
```
rule.id:60122 and data.win.eventdata.ipAddress:192.168.56.30
```

---

## 🧠 Triage Findings

1. **Sequence:** many `60122` failures → `92657` (auth success) → `92653` (interactive session) within roughly 15–20 seconds — the classic signature of a successful password-guessing attack.
2. **Account:** `Administrator`, a high-privilege account — this raises the severity significantly compared to a standard user compromise.
3. **Session instability:** the session logged off and reconnected 4 times shortly after establishment (`67023`), consistent with reconnect attempts seen in the attacker's RDP client output.
4. **Verdict:** **True Positive — Confirmed Compromise.** The attacker authenticated and obtained an interactive session on a privileged account.

---

## 🎯 MITRE ATT&CK Mapping

| Tactic | Technique | Evidence |
| :--- | :--- | :--- |
| Credential Access | T1110.001 — Password Guessing | Repeated Rule `60122` |
| Initial Access / Persistence | T1078 — Valid Accounts | Rule `92657` successful NTLM auth |
| Lateral Movement | T1021.001 — Remote Desktop Protocol | Rule `92653` interactive RDP session |

---

## 🚩 Indicators of Compromise (IOCs)

| Type | Value |
| :--- | :--- |
| Source IP | `192.168.56.30` |
| Compromised Account | `Administrator` |
| Target Service | RDP (TCP 3389) |
| Rule IDs | 60122, 92657, 67028, 67022, 92653, 67023 |

---

## 🛡️ Response & Recommendations

**Containment (immediate):**
- Disconnect the active RDP session and disable/reset the `Administrator` account immediately — this is a privileged account compromise
- Block `192.168.56.30` at the firewall

**Scoping:**
- Review post-logon activity: process creation (Sysmon Event ID `1`), network connections (Sysmon Event ID `3`), PowerShell activity (Event ID `4104`)
- Check whether the same password is reused on other accounts or hosts

**Prevention:**
- Enforce an account lockout policy to stop unlimited password guessing
- Enforce strong passwords and MFA for remote access, especially for privileged accounts
- Restrict RDP exposure (VPN / RD Gateway / allowlisted IPs only)
- Avoid using built-in `Administrator` for direct RDP login; use named accounts with least privilege

---

## 📝 Lessons Learned
- A successful-logon rule (`92657`) and an interactive-session rule (`92653`) tell different parts of the story — check both, not just one, before confirming compromise.
- A compromised **privileged** account (`Administrator`) should always be treated as higher severity than a standard user account.
- Repeated logoff/reconnect events right after a new session can be a useful secondary indicator worth investigating, not just background noise.
