# SOC Home Lab: SMB Brute-Force Detection & Incident Response

A spare-time home lab built to practice detection engineering end to end — not just configuring a SIEM, but proving its default rules actually catch a realistic attack, finding out when they don't, and fixing the gap with a tested custom correlation rule.

**Full incident report:** [Incident Report (PDF)](docs/incident-report.pdf)

## TL;DR

Simulated an SMB password brute-force attack against a Windows host monitored by Wazuh. The SIEM's default ruleset logged every failed login individually but never escalated the burst into a high-severity alert — a realistic attack would have gone unnoticed by anyone triaging only high-severity alerts. Closed that gap with a custom correlation rule, then built a second rule escalating specifically when the brute-force burst is immediately followed by a successful logon (the moment an account is actually compromised). Getting both rules to actually fire live surfaced two non-obvious Wazuh behaviors that only showed up through live testing — see [Debugging Notes](#debugging-notes-the-interesting-part) below.

## Lab Environment

Three VirtualBox VMs on one isolated host-only network:

| Host | Role |
|---|---|
| SIEM-01 (Ubuntu, Wazuh 4.14) | SIEM — log collection, correlation rules, dashboard |
| WIN10-VICTIM (Windows 10 + Sysmon) | Target host, forwards Windows Security + Sysmon events via the Wazuh agent |
| KALI-ATTACKER (Kali Linux) | Runs the simulated attack over SMB |

## Attack Timeline

1. **Recon** — `nmap` confirmed SMB (445) open on WIN10-VICTIM.
2. **Brute force** — Hydra's SMB module failed outright (outdated, incompatible with modern SMB2/SMB3 negotiation); `netexec` (nxc) was substituted and authenticated successfully after a short password-list attempt.
3. **Detection gap exposed** — the dashboard showed each failed logon individually but raised no escalated alert for the attack as a whole.
4. **Gap closed** — custom rule 100100 (below) fired correctly on a clean re-test.
5. **Escalation confirmed** — custom rule 100101 fired 14ms after 100100, flagging the successful logon as a likely compromised account.

## Detection Gap & Custom Rules

Each failed logon generated Windows Security Event ID 4625, collected from the Windows Security channel by the Wazuh agent, and matched by Wazuh's default rule `60122` ("Logon Failure") at severity level 5 — informational only. Nothing in the default ruleset correlated repeated failures into one high-severity alert.

**Rule 100100** — escalates when the same source IP produces 3+ failed-logon events within a 120-second window:

```xml
<rule id="100100" level="10" frequency="3" timeframe="120">
  <if_matched_sid>60122</if_matched_sid>
  <same_field>win.eventdata.ipAddress</same_field>
  <description>Multiple Windows logon failures within 2 minutes - possible brute force attack</description>
  <mitre>
    <id>T1110</id>
  </mitre>
  <group>authentication_failures,</group>
</rule>
```

**Rule 100101** — escalates further when a brute-force burst is immediately followed by a successful logon from the same source (a guessed password that actually worked):

```xml
<rule id="100101" level="12" timeframe="300">
  <if_sid>92652</if_sid>
  <if_matched_sid>100100</if_matched_sid>
  <same_field>win.eventdata.ipAddress</same_field>
  <description>Brute-force burst followed by a successful logon - possible compromised account</description>
  <mitre>
    <id>T1078</id>
  </mitre>
  <group>authentication_success,</group>
</rule>
```

Both rules were validated with `wazuh-logtest` before every deployment and confirmed firing correctly against live, re-run attack traffic — not just checked for syntax.

**Confirmed live in the dashboard:**

![Rule 100100 firing](images/rule-100100-firing.png)
*Rule 100100 (level 10, T1110) firing on the brute-force burst.*

![Rule 100101 firing](images/rule-100101-firing.png)
*Rule 100101 (level 12, T1078) firing on the same run, moments after 100100 — the successful logon that followed the burst.*

![Rule 100100 firing consistently across re-tests](images/rule-100100-consistent-firing.png)
*Rule 100100 firing across three separate attack re-runs, not a one-off result.*

## Debugging Notes (the interesting part)

Two non-obvious issues came up getting the rules to fire live:

- **Generic `same_srcip` doesn't work on Windows events.** The first version of rule 100100 used `<same_srcip />` to correlate failures by source. It looked right and loaded without error — but Wazuh's Windows eventchannel decoder never populates the generic `srcip` field at all; the real source address lives under `win.eventdata.ipAddress`. Confirmed via raw alert JSON, fixed by switching to `<same_field>win.eventdata.ipAddress</same_field>`.
- **Wazuh only raises the single most specific matching rule per log.** Rule 100101 initially matched the raw successful-logon event (ID 4624) directly — and never fired. The successful logon was already being claimed by Wazuh's own built-in rule `92652` (its NTLM/pass-the-hash detector), and Wazuh suppresses a less-specific rule once a more specific one matches the same log. Fixed by chaining 100101 off rule `92652` itself (`<if_sid>92652</if_sid>`) rather than the raw event field.

A known limitation this leaves: because 100101 chains off rule 92652, it only fires when the successful logon matches that NTLM-specific pattern — a successful logon via a different auth path (e.g. Kerberos) wouldn't trigger the escalation.

## MITRE ATT&CK Mapping

| Technique | ID | Observed in this lab |
|---|---|---|
| Active Scanning | T1595 | `nmap` service/version scan identified SMB (445) open |
| Brute Force | T1110 | `netexec` password-guessing against SMB auth; caught by rule 100100 |
| Valid Accounts | T1078 | Guessed credential pair authenticated successfully; escalated by rule 100101 |

## Remediation Recommendations

- Enforce an account lockout policy — the victim host allowed unlimited failed logon attempts
- Enable SMB signing — `netexec` reported signing disabled on the target
- Keep SMBv1 disabled (already true in this environment; worth a standing baseline check)
- Require strong, unique passwords and MFA on any account reachable over the network
- Restrict SMB exposure to only the hosts/segments that need it
- Tune correlation thresholds for "low and slow" brute-force patterns, not just high-volume attacks
- A 3-failures/120s threshold suits a quiet lab; a live network would need a higher threshold or extra correlation (distinct usernames, geolocation) to avoid false positives

## Tools Used

| Tool | Role |
|---|---|
| Wazuh 4.14 | SIEM — log collection, correlation rules, dashboard |
| Sysmon (SwiftOnSecurity config) | Extended Windows telemetry |
| nmap | Service/version discovery |
| Hydra | Attempted brute-force tool, ruled out |
| netexec (nxc) | SMB authentication and brute-force testing |
| smbclient | Manual credential verification |
| wazuh-logtest | Local rule validation before deployment |

---

IP addresses and hostnames throughout are lab-internal and renamed for readability.
