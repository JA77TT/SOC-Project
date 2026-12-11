# Incident Report 01: RDP Brute-Force Attack Detection & Alert Triage

## 📋 Executive Summary
* **Incident Title:** Unsuccessful RDP Brute-Force Attack via NTLM/NLA
* **Classification:** True Positive (Blocked / Unsuccessful Credential Attack)
* **MITRE ATT&CK Mapping:** `T1110` — Brute Force
* **Target Host:** Windows 10 Endpoint (`192.168.56.20` | Agent: `soclab-agent`)
* **Attacker Source:** Kali Linux (`192.168.56.30` | Leaked Workstation Name: `kali`)
* **Status:** Closed — No Compromise Confirmed

---

# Scenario 1: RDP Brute-Force Attack

| Field | Detail |
|-------|--------|
| Attacker | Kali Linux (192.168.56.30) |
| Target | Windows 10, soclab-agent (192.168.56.20) |
| Tool | Nmap, Hydra |
| MITRE ATT&CK | T1110.001 Brute Force: Password Guessing |
| Detection | Event ID 4625, Wazuh rule 60122 and 60204 |

## Objective
Simulate repeated password guessing over RDP and verify the pipeline (Windows logging → Wazuh agent → Wazuh manager) detects it.

## 1. Reconnaissance
```bash
nmap -p 3389 192.168.56.20
```
![Nmap result](images/01-nmap.png)

## 2. Attack
```bash
hydra -l <username> -P <wordlist> rdp://192.168.56.20
```
<!-- TODO: exact command from attack notes (no real passwords) -->

![Hydra running](images/02-hydra.png)

## 3. Detection
Each failed attempt generated **Event ID 4625 (An account failed to log on)**.

| Rule | Description | Meaning |
|------|-------------|---------|
| 60122 | Logon failure | Fires on each failed logon |
| 60204 | Multiple Windows logon failures | Correlation: many failures in a short time = brute force |

![Wazuh alerts](images/03-wazuh-alerts.png)

## 4. Investigation

| Field | Value | Why it matters |
|-------|-------|----------------|
| `data.win.eventdata.ipAddress` | 192.168.56.30 | Single source IP for all failures |
| `data.win.eventdata.targetUserName` | TODO | Targeted account |
| `data.win.eventdata.logonType` | TODO | 10 = RDP, 3 = Network (common with NLA) |
| `data.win.eventdata.subStatus` | TODO | e.g. `0xC000006A` = wrong password |
| Event count | TODO | High volume in a short window |

![Alert details](images/04-alert-details.png)

**Verdict:** Many failed logons from one IP against one account within seconds, plus rule 60204 firing = **true positive** brute-force activity.

## 5. Response & Recommendations
- Block/isolate source IP 192.168.56.30
- Check for **Event ID 4624** from the same IP after the failures (possible compromise, see Scenario 2)
- Verify with the account owner; reset password if needed

**Prevention:** account lockout policy, NLA, strong passwords/MFA, don't expose RDP directly (use VPN/gateway).

## 6. Lessons Learned
- Audit Policy must log failed logons, otherwise no 4625 events appear
- Single failures (60122) are noisy; the correlation rule (60204) makes the alert actionable
