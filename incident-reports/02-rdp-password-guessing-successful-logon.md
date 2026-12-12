# 🚨 Incident Report 02: RDP Password Guessing Leading to Successful Logon

| Field | Detail |
| :--- | :--- |
| **Incident Type** | Credential Attack → Successful Compromise |
| **Severity** | 🔴 High |
| **Verdict** | True Positive — Confirmed Compromise |
| **Affected Host** | `soclab-agent` (Windows 10, `192.168.56.20`) |
| **Attacker Source** | `192.168.56.30` (Kali Linux) |
| **Related Report** | [01 - RDP Brute-Force Detection & Alert Triage](incident-reports/01-rdp-brute-force-triage.md) |

---

## 📌 Executive Summary
Following repeated failed RDP logon attempts against the "Administrator" account from `192.168.56.30`, Wazuh detected a successful network authentication (Event ID `4624`) from the same source. The account that succeeded holds full local administrator privileges, and an elevated token was issued immediately after logon — confirming the attacker gained administrative access to the host.

This incident is linked to [Report 01](incident-reports/01-rdp-brute-force-triage.md) by source IP only (`192.168.56.30`, workstation `kali`). The attacker targeted a different account ("Administrator" instead of "Win10") roughly 3.5 hours after the attempts documented in Report 01 — a separate authentication attempt by the same actor, not a continuation of the earlier session.

---

## ⏱️ Attack Timeline (UTC+8, 11 Dec 2026)

| Time | Event | Log Source |
| :--- | :--- | :--- |
| 15:30:32.889 – 15:30:44.972 | 5 failed logon attempts against "Administrator" (Rule `60122`, Event ID `4625`) | Windows Security |
| **15:30:44.979** | **Successful network authentication** — Rule `92657` (Event ID `4624`, Logon Type 3) | Wazuh |
| 15:30:44.975 | Elevated privileges assigned to new logon (Event ID `4672`) | Windows Security |
| 15:30:48.169 | Session logged off (Event ID `4634`, Rule `60137`) | Windows Security |

Session duration: **~2.46 seconds** — consistent with an automated tool authenticating and disconnecting rather than a manual interactive session.

![Event 4634 user logoff](../docs/02-RDP-user-logoff.png)

---

## 🔍 Detection & Log Analysis (Blue Team)

### Phase 1: Failed Logons
Repeated Event ID `4625` alerts triggered Wazuh Rule `60122` (logon failure) against the "Administrator" account, identical in pattern to Report 01 but targeting a different account. No correlation alert was confirmed for this window — only the individual rule `60122` was observed firing.

### Phase 2: Successful Logon
Immediately after the failures, Event ID `4624` (An account was successfully logged on) appeared from the **same source IP**, triggering Wazuh Rule `92657`.

![Wazuh 4624 alert](../docs/02-Wazuh-alert.png)
![Event 4624 full log](../docs/02-RDP-fullLog-4624.png)

**Key fields from the 4624 event:**

| Field | Value | Analysis |
| :--- | :--- | :--- |
| `data.win.eventdata.ipAddress` | `192.168.56.30` | Same IP as the failed attempts |
| `data.win.eventdata.workstationName` | `kali` | Attacker hostname, not a corporate asset |
| `data.win.eventdata.targetUserName` | `Administrator` | Built-in privileged account, not a standard user |
| `data.win.eventdata.logonType` | `3` | Network logon via NTLM — not an interactive desktop session |
| `data.win.eventdata.authenticationPackageName` | `NTLM` (NTLM V2, key length 128) | Standard network authentication |
| `data.win.eventdata.elevatedToken` | `Yes` | Full administrative token granted |
| Wazuh Rule ID | `92657` (Level 6) | "Successful Remote Logon Detected... possible pass-the-hash attack... Possible RDP connection" |

**Supporting Event — 4672 (Special Privileges Assigned)**

Privileges granted include `SeDebugPrivilege`, `SeBackupPrivilege`, `SeRestorePrivilege`, `SeTakeOwnershipPrivilege`, `SeImpersonatePrivilege` — a full administrative privilege set. This confirms the attacker received complete control of the host, not just a valid credential.

![Event 4672 special privileges](../docs/02-RDP-special-previllage.png)

### DQL Queries Used

Failed attempts from the attacker:
```
data.win.system.eventID:4625 and data.win.eventdata.ipAddress:192.168.56.30
```

Successful logon from the same source (compromise check):
```
data.win.system.eventID:4624 and data.win.eventdata.ipAddress:192.168.56.30
```

Confirm privilege level granted:
```
data.win.system.eventID:4672 and data.win.eventdata.subjectUserName:Administrator
```

---

## 🧠 Triage Findings

1. **Pattern:** multiple `4625` failures → one `4624` success from the same IP against the same account within a short window. This is the signature of a **successful brute-force / password guessing attack**.
2. **Source:** `192.168.56.30` with workstation name `kali` is not a known or authorized host — same attacker infrastructure as Report 01.
3. **Relationship to Report 01:** same source IP, different target account, ~3.5 hours apart. Correlated by actor, not a continuous session or privilege escalation from Report 01.
4. **Access level:** Logon Type 3 confirms NTLM network authentication succeeded. There is no evidence of an interactive desktop session (Logon Type 10) in the collected logs — the short ~2.46 second session is more consistent with automated/scripted credential validation than manual interactive use. Event ID `4672` confirms the session still carried a full administrative token regardless of session type.
5. **Verdict:** **True Positive — Confirmed Compromise.** The built-in Administrator account was successfully authenticated to by an unauthorized host and granted elevated privileges.

---

## 🎯 MITRE ATT&CK Mapping

| Tactic | Technique | Evidence |
| :--- | :--- | :--- |
| Credential Access | T1110.001 — Password Guessing | Repeated Event ID `4625` (Rule `60122`, x5) against "Administrator" |
| Initial Access | T1021.001 — Remote Desktop Protocol | Network logon (Type 3) via RDP service, Rule `92657` |
| Privilege Escalation / Defense Evasion | T1078.002 — Valid Accounts (Local Accounts) | Successful authentication as built-in Administrator with elevated token (Event ID `4672`) |

---

## 🚩 Indicators of Compromise (IOCs)

| Type | Value |
| :--- | :--- |
| Source IP | `192.168.56.30` |
| Workstation Name | `kali` |
| Compromised Account | `Administrator` |
| Target Service | RDP (TCP 3389) |
| Logon ID (compromised session) | `0x3C9B46E` |

---

## 🛡️ Response & Recommendations

**Containment (immediate):**
- Disable or reset the Administrator account password
- Block `192.168.56.30` at the firewall
- Terminate any active sessions tied to Logon ID `0x3C9B46E`

**Scoping:**
- Review post-logon activity from the compromised account: process creation (Sysmon Event ID `1`), network connections (Sysmon Event ID `3`), and PowerShell activity (Event ID `4104`)
- Check for persistence mechanisms created during the ~2.46 second session (scheduled tasks, new services, registry run keys)
- Check whether the same credential is reused on other hosts

**Recovery:**
- Rotate credentials for all local accounts on the host as a precaution
- Rebuild/restore the host from a known-good snapshot if persistence is found

**Prevention:**
- Disable or rename the built-in Administrator account (a common brute-force target)
- Enforce an account lockout policy to stop unlimited password guessing
- Enforce strong passwords and MFA for remote access
- Restrict RDP exposure (VPN / RD Gateway / allowlisted IPs only)

---

## 📝 Lessons Learned
- A `4625` alert alone means an **attempt**. A `4625` → `4624` sequence from the same source means a **compromise**. Always check for a follow-up success after brute-force alerts.
- Logon Type matters, but don't over-interpret it: Type 3 confirms network authentication succeeded — it does not by itself confirm an interactive desktop session was established.
- Event ID `4672` (special privileges) is a critical corroborating signal — it confirms what level of access was granted, not just that a logon succeeded.
- The same attacker IP can target multiple accounts on a host over time, not necessarily in one continuous session — correlate by source IP across incidents even when the target account changes.
