# Incident Report 01: RDP Brute-Force Attack Detection & Alert Triage

## 📋 Executive Summary
* **Incident Title:** Unsuccessful RDP Brute-Force Attack via NTLM/NLA
* **Classification:** True Positive (Blocked / Unsuccessful Credential Attack)
* **MITRE ATT&CK Mapping:** `T1110` — Brute Force
* **Target Host:** Windows 10 Endpoint (`192.168.56.20` | Agent: `soclab-agent`)
* **Attacker Source:** Kali Linux (`192.168.56.30` | Leaked Workstation Name: `kali`)
* **Status:** Closed — No Compromise Confirmed

---

Field	Detail
Attacker	Kali Linux (192.168.56.30)
Target	Windows 10, soclab-agent (192.168.56.20)
Tool	Hydra
MITRE ATT&CK	T1110.001 Brute Force: Password Guessing
Detection	Windows Security Event ID 4625, Wazuh rule 60122 and 60204
Objective

Simulate an attacker trying to gain access to a Windows host by repeatedly guessing passwords over RDP, and verify that the SOC pipeline (Windows logging → Wazuh agent → Wazuh manager) detects and alerts on it.

1. Reconnaissance

The attacker first confirmed RDP was open on the target:

bash
nmap -p 3389 192.168.56.20

Nmap result

2. Attack

Hydra was used to attempt many passwords against an RDP account:

bash
hydra -l <username> -P <wordlist> rdp://192.168.56.20
<!-- TODO: replace with the exact command from the Merah chat (no real passwords) -->

Hydra running

3. Detection

Each failed attempt generated a Windows Security Event ID 4625 (An account failed to log on), forwarded to Wazuh by the agent.

Wazuh Rule	Description	Meaning
60122	Logon failure	Fires on each individual failed logon
60204	Multiple Windows logon failures	Correlation rule: fires when many failures occur in a short time, indicating brute force

Wazuh alerts

4. Investigation

Key fields reviewed in the alert details:

Field	Value	Why it matters
data.win.eventdata.ipAddress	192.168.56.30	Single source IP for all failures
data.win.eventdata.targetUserName	TODO	Account being targeted
data.win.eventdata.logonType	10 or 3	10 = RemoteInteractive (RDP); 3 = Network (seen with NLA)
data.win.eventdata.status / subStatus	TODO	Reason for failure, e.g. 0xC000006A = wrong password
Number of events	TODO	High volume in a short window

Alert details

Analysis: A large number of failed logons from one internal IP against the same account within seconds is not normal user behavior. Combined with rule 60204 firing, this is a true positive for brute-force activity.

<!-- TODO: add your own analysis notes from the Biru chat -->
5. Response & Recommendations

In a real environment, an analyst would:

Block or isolate the source IP (192.168.56.30)
Check for any Event ID 4624 (successful logon) from the same IP after the failures, which would indicate a compromise (see Scenario 2)
Confirm with the account owner and reset the password if needed

Preventive controls:

Enforce an account lockout policy
Require Network Level Authentication (NLA) and strong passwords / MFA
Do not expose RDP directly; place it behind a VPN or gateway
6. Lessons Learned
Windows Audit Policy must log failed logons, otherwise no 4625 events are generated.
Individual failures (60122) are noisy; the correlation rule (60204) is what turns them into an actionable brute-force alert.
