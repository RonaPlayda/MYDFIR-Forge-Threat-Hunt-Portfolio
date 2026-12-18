# Possible logon breach on MTS-DC

**Incident 1305 · Rona Playda · MYDFIR Forge lab · Tier 1 SOC**

[Open the full five-page PDF report](./Incident_1305_MYDFIR_MITRE.pdf) · [View all six screenshots](#supporting-evidence) · [KQL appendix](#kql-appendix)

**HIGH SEVERITY     /     OPEN     /     SUSPECTED ACCOUNT COMPROMISE**

## Findings

| Field | Observed evidence |
| --- | --- |
| Time | October 20, 2026. First failure at 4:10:44 AM. Last suspected reset command at 11:40:03 PM. Defender export time zone unverified. |
| Host and account | mts-dc.mts.local   •   mts\administrator   •   SID ending in 2101 |
| Source IP | 93.123.109[.]204   •   AbuseIPDB showed 100% abuse confidence and 1,436 reports at lookup. Historical reputation is unknown. |
| Workstation | D03S10 appeared on one network logon at 3:36:37 PM. |
| Authentication | 48 failures, 8 successes and 1 attempted logon. The three successful RemoteInteractive records contain IDs 8700556 and 8700294. |
| Process evidence | PowerShell launched net.exe and nltest.exe. Later, cmd.exe launched net user commands with masked arguments targeting six account names. |

## Investigation Summary

Defender flagged possible brute force against a critical asset. Between 4:10 and 4:45 AM, the source IP generated 48 NTLM failures against temp, mts, test, admin and user. None targeted administrator. Almost 11 hours later, administrator authenticated from the same IP at 3:31:54 PM. The evidence does not establish how the credentials were obtained.

At 3:36:44 PM, Defender recorded successful RDP authentication using Negotiate. At 3:36:59 PM, ServerManagerLauncher.exe under 8700556 started elevated ServerManager.exe under 8700294. This connects the two logon contexts. Server Manager startup alone does not establish privilege escalation.

At 3:37:14 PM, PowerShell under 8700556 launched net group "domain admins" /domain and nltest /domain_trusts. The commands queried privileged group membership and domain trusts. Their output was unavailable.

From 11:32 to 11:40 PM, seven commands suggested password reset attempts. The limited token under 8700556 targeted krbtgt and Zach.Balrog. Elevated commands under 8700294 targeted Raymond.Park, Zach.Balrog, Athena.Pierce, Cody.Lee and MTS-Administrator. The matching IDs support correlation, but the later records do not identify the remote operator.

## MITRE ATT&CK mapping

The strongest evidence is the sequence of discovery commands under logon ID 8700556, 30 seconds after RDP authentication. The records confirm command execution. They do not establish who controlled the account or what the commands returned.

### Observed execution and discovery

| Tactic and technique | Evidence from October 20 |
| --- | --- |
| Execution • T1059.001 · PowerShell | PowerShell started at 3:37:04 PM and launched net.exe and nltest.exe ten seconds later. |
| Execution • T1059.003 · Windows Command Shell | At 11:29:47 PM, cmd.exe started under 8700556. It later launched net user commands. |
| Discovery • T1069.002 · Domain Groups | net group "domain admins" /domain queried membership of the Domain Admins group. |
| Discovery • T1482 · Domain Trust Discovery | nltest.exe /domain_trusts queried trust relationships between domains. |
| Discovery • T1087 · Account Discovery | net user requested an account list. A later query specifically targeted krbtgt. |

### Techniques requiring validation

| Possible tactic and technique | Evidence and limitations |
| --- | --- |
| Credential Access • T1110 · Brute Force | 48 failures targeted five usernames. None targeted administrator. A successful password guess remains unproven. |
| Initial Access • T1078 · Valid Accounts | The administrator account authenticated from a high-risk IP. Verify whether the account owner authorized the access. |
| Lateral Movement • T1021.001 · Remote Desktop Protocol | RemoteInteractive logons confirm RDP access. No evidence establishes movement from another compromised internal host. |
| Persistence or Privilege Escalation • T1098 · Account Manipulation | Seven commands suggest password reset attempts against six accounts. Reset outcomes and intent remain unknown. Elevated tokens alone do not establish privilege escalation. |

Reference    /    MITRE ATT&CK Enterprise Matrix     •     https://attack.mitre.org/matrices/enterprise/

## Who, What, When, Where, Why, How

| Question | Evidence and assessment |
| --- | --- |
| Who | The account was mts\administrator (SID ending in 2101). The person using it and actual group memberships remain unknown. |
| What | Defender flagged possible brute force. Remote access and discovery commands are confirmed. The credential source is unknown. |
| When | October 20, 2026, as displayed in Defender. The export does not identify the time zone. Whether activity continued beyond the export is unknown. |
| Where | The source IP reached a critical asset, mts-dc.mts.local. D03S10 appeared on one network logon. Confirm the server role and client identity. |
| Why | The activity could help someone identify and take control of privileged accounts. Intent remains unverified. |
| How | RemoteInteractive logons used Negotiate. PowerShell launched net.exe and nltest.exe. Later, cmd.exe launched account commands. |

## Recommendations

1. Escalate for urgent review. Keep Incident 1305 open. Ask Incident Response and the Active Directory team to verify the server role, account permissions and the existing Benign Positive label against approved testing or maintenance records.

2. Contain unauthorized access. Preserve the source logs. Under the response playbook, restrict the source IP, terminate unauthorized RDP sessions and secure affected accounts. Coordinate any domain controller isolation with the service owner.

3. Determine whether any passwords changed. Review Event 4724 audit outcomes and account change history on relevant domain controllers. Prioritize krbtgt and MTS-Administrator. Have the directory team assess recovery needs if a change is confirmed.

4. Check for additional impact. Search other hosts for the source IP and account SID. Review privileged group changes and new accounts. Restrict remote administration to approved access paths with MFA.

5. Restore audit visibility. Verify collection and retention for MTS-DC. Confirm containment, document the reset outcomes and assign unresolved actions before closure.

The available evidence does not confirm authorization, password changes, lateral movement or ongoing access. No response action has been verified.

30-MINUTE TRIAGE TARGET    /    Actual elapsed time and SLA compliance were not verified.

## Supporting evidence

### 1. IP reputation

AbuseIPDB reported 100% abuse confidence for 93.123.109[.]204 at lookup. Reputation alone cannot establish who used the address.

![IP reputation](./evidence-1.png)

### 2. Authentication records

The administrator records show network and remote interactive activity from the same source. D03S10 appears on one network event.

![Authentication records](./evidence-2.png)

### 3. Remote interactive logon IDs

The three successful RemoteInteractive records at 3:36:44 PM contain two distinct logon IDs, 8700294 and 8700556. The record count does not establish three RDP connections.

![Remote interactive logon IDs](./evidence-3.png)

### 4. Domain trust discovery

PowerShell launched nltest.exe /domain_trusts under logon ID 8700556, 30 seconds after the RDP logon. The command output is unavailable.

![Domain trust discovery](./evidence-4.png)

### 5. Account commands and token levels

The command lines show masked arguments for krbtgt and five other accounts. The later commands ran with high integrity under 8700294. The net1.exe child rows do not count as separate reset attempts.

![Account commands and token levels](./evidence-5.png)

### 6. Security audit coverage

Sentinel returned seven SecurityEvent records from MTS-ContractorPC1 only. The search yielded no MTS-DC audit records to establish whether the resets succeeded.

![Security audit coverage](./evidence-6.png)

Sources    /    Defender exports 5–7 and screenshots from the original Tier 1 investigation report

## KQL appendix

This sanitized version combines the two Defender searches. Replace the example values and set the portal time range to include the event. Verify UTC conversion and keep the correlation within one device boot.

```kusto
let hostName = "server.example.test";
let sourceIP = "192.0.2.10";
let startTime = datetime(2026-10-20);
let endTime = startTime + 1d;
let sessions = DeviceLogonEvents
| where Timestamp >= startTime and Timestamp < endTime
| where DeviceName =~ hostName and RemoteIP == sourceIP
| where ActionType == "LogonSuccess" and LogonType == "RemoteInteractive"
| where LogonId > 0
| summarize FirstRDP = min(Timestamp) by DeviceId, LogonId;
DeviceProcessEvents
| where Timestamp >= startTime and Timestamp < endTime
| where DeviceName =~ hostName
| join kind=inner sessions on DeviceId, LogonId
| where Timestamp >= FirstRDP
| project Timestamp, FirstRDP, AccountName, LogonId, FileName,
          ProcessCommandLine, InitiatingProcessFileName,
          InitiatingProcessLogonId, ProcessRemoteSessionIP
| order by Timestamp asc
```

This query matches the child process's logon ID. I also checked the parent ID separately to identify launches across contexts. A match on the parent alone does not place the child in that same session.


