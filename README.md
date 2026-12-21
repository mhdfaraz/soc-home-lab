# SOC Home Lab: SIEM Detection & Incident Triage

A hands-on home lab built to practice SOC L1 skills: deploying a SIEM, generating and detecting an SSH brute-force attack, writing custom detection rules mapped to MITRE ATT&CK, and documenting the incident.

## Architecture

Three VMs isolated on a single VirtualBox NAT Network (`soclab`), with no bridged access to the host network.

| VM | Role | OS | IP |
|---|---|---|---|
| `wazuh-server` | Wazuh manager, indexer, dashboard | Ubuntu | 10.0.2.4 |
| `vic` (agent name `vicanalysis`) | Monitored target, runs Wazuh agent | Ubuntu Server | 10.0.2.15 |
| Kali | Attacker | Kali Linux | 10.0.2.3 |

```
 ┌────────────┐        attacks         ┌────────────┐
 │    Kali    │ ────────────────────▶ | Victim VM   │
 │ 10.0.2.3   │   nmap, hydra (SSH)    │ 10.0.2.15  │
 └────────────┘                        └──────┬─────┘
                                               │ Wazuh agent
                                               ▼
                                      ┌──────────────────┐
                                      │  Wazuh Server    │
                                      │  10.0.2.4        │
                                      │  manager/indexer/│
                                      │  dashboard       │
                                      └──────────────────┘
```

## What this lab demonstrates

- Deploying a Wazuh SIEM (manager, indexer, dashboard) from scratch on Ubuntu
- Deploying and connecting a Wazuh agent to a monitored endpoint
- Running realistic attacker tooling (Nmap, Hydra) against a target in an isolated environment
- Reading and filtering SIEM alerts (Threat Hunting / Discover) by agent, rule group, and rule ID
- Writing custom detection rules in `local_rules.xml`, layered on top of Wazuh's default ruleset
- Mapping detections to MITRE ATT&CK techniques
- Producing a written incident report from the alert data

## Attack walkthrough

1. **Reconnaissance:** `nmap -sV -p- 10.0.2.15` from Kali identified two open services on the victim: OpenSSH 10.2p1 (port 22) and Apache httpd 2.4.66 (port 80).
2. **Brute force:** `hydra -l labuser -P /usr/share/wordlists/rockyou.txt ssh://10.0.2.15 -t 4` ran a dictionary attack against a throwaway, non-privileged account (`labuser`) created specifically as the test target.
3. **Compromise confirmed:** Hydra recovered the password `iloveyou`. A follow-up SSH login with that credential generated a clean "Accepted password" log entry on the victim, confirming successful authentication.
4. **Detection:** Wazuh's default ruleset flagged 18 failed authentication events (rule 5760, `sshd: authentication failed`) and the subsequent successful login (rule 5715, `sshd: authentication success`).
5. **Custom detection:** Two custom rules (below) correlate the pattern and escalate severity on the successful login, which is the signal that the attack succeeded rather than just being attempted.

## Custom detection rules

Written in `/var/ossec/etc/rules/local_rules.xml` on the Wazuh manager:

```xml
<group name="local,syslog,sshd,">

  <rule id="100100" level="10">
    <if_sid>5760</if_sid>
    <description>Custom: SSH brute force detected from external source</description>
    <mitre>
      <id>T1110</id>
    </mitre>
    <group>authentication_failures,</group>
  </rule>

  <rule id="100101" level="12">
    <if_sid>5715</if_sid>
    <if_matched_sid>100100</if_matched_sid>
    <description>Custom: Successful SSH login following brute force pattern - possible compromise</description>
    <mitre>
      <id>T1110</id>
      <id>T1078</id>
    </mitre>
    <group>authentication_success,</group>
  </rule>

</group>
```

| Rule ID | Level | Trigger | MITRE ATT&CK |
|---|---|---|---|
| 100100 | 10 | Base rule 5760 (repeated SSH auth failures) | T1110 – Brute Force |
| 100101 | 12 | A successful login (5715) immediately after rule 100100 fires | T1110, T1078 – Brute Force, Valid Accounts |

Rule 100101's higher severity reflects that a successful login following a detected brute-force pattern is a much stronger signal than either event alone — it's the difference between "someone is trying" and "someone got in."

## Screenshots

| # | Shows |
|---|---|
| 1 | Nmap scan identifying open ports on the victim |
| 2 | Hydra recovering the `labuser` password |
| 3 | Wazuh dashboard: 18 failed-authentication alerts |
| 4 | Wazuh dashboard: successful-authentication alerts, confirming the attack worked |
| 5 | `local_rules.xml` — the custom rule definitions |
| 6 | Threat Hunting events filtered to `rule.id:100100 or 100101`, showing both custom rules firing in sequence |

## Incident report

A full writeup of this attack, formatted as a SOC analyst's incident report (timeline, evidence, MITRE mapping, remediation recommendations), is included: see `incident-report.pdf` / `incident-report.md`.

## Lessons learned

- Wazuh's default ruleset detects repeated SSH failures well, but doesn't by default escalate when a successful login follows that pattern — this gap was the motivation for the custom rules.
- Hydra's password-only attack mode doesn't always generate a full interactive session log; a manual follow-up login was needed to produce a clean "Accepted password" event for correlation.
- Running attacker tooling and a SIEM side-by-side made it much clearer *why* detection engineering (writing your own rules) adds value beyond out-of-the-box alerting.

## Environment notes

Built entirely in VirtualBox on a single laptop, with all three VMs on an isolated NAT Network with no bridged adapter — no traffic reaches the host network or the internet-facing LAN at any point in this exercise.

## Tools used

Wazuh 4.14, Kali Linux, Ubuntu Server, Hydra (THC-Hydra), Nmap, VirtualBox.
