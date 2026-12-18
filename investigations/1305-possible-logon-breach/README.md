# Possible logon breach | RDP and Active Directory discovery

**Rona Playda · MYDFIR Forge lab · Incident 1305**  
Microsoft Defender XDR · Microsoft Sentinel · KQL · Tier 1 triage

**Decision — High severity. Escalate for urgent review and keep the case open.** Within 30 seconds of a successful administrator RDP logon, PowerShell launched queries for Domain Admins membership and domain trusts. Later commands suggested password reset attempts involving six accounts, including `krbtgt`. I could verify command execution. The available audit logs could not establish whether any password changed.

## What justified escalation?

I used a 30-minute triage target to prioritize the questions that would change my decision. The most useful question was whether I could tie the discovery commands to the remote logon. The source IP's reputation alone couldn't answer that.

| October 20, 2026 | Evidence | Assessment |
|---|---|---|
| 04:10–04:45 | 48 failed NTLM logons across five usernames from one external IP | Possible credential guessing. None targeted the administrator username. |
| 15:31:54 | First successful administrator network logon from that IP | The gap of nearly 11 hours and the different usernames leave the credential source unknown. |
| 15:36:44 | Three successful RemoteInteractive records with two logon IDs | RDP authentication confirmed. The events do not establish three separate connections. |
| 15:36:59 | Server Manager launched from context A into elevated context B | This connected the two logon IDs. Normal server startup could explain the elevation. |
| 15:37:14 | PowerShell in context A launched `net group "domain admins" /domain` and `nltest /domain_trusts` | The same logon ID tied both discovery commands to remote access. This was my escalation point. |
| 23:32–23:40 | Seven apparent password reset commands across both contexts | Six distinct account names appeared. One was targeted in both limited and elevated contexts. |

Times follow the Defender export. Its time zone was unverified. A and B replace the two logon IDs. The later command records lacked a remote IP, so I could not establish that one person controlled the session throughout the evening.

## How I checked the evidence

I counted **57 authentication events** from the source on the affected server. Of those, 48 failed, eight succeeded and one recorded an attempt. Five successes were network logons and three were remote interactive. I used the remote interactive records to identify the logon IDs, then checked the process and parent logon IDs on the same device.

### Reusable KQL for the session check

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

### What prevented impact confirmation?

I broadened the Sentinel search to all hosts for October 20–21 UTC. Only seven SecurityEvent records appeared, all from a different workstation. The affected server had no records in that result. The missing audit coverage left password reset outcomes unresolved.

## MITRE ATT&CK

| Evidence | Technique | Confidence |
|---|---|---|
| Repeated failures | [T1110 · Brute Force](https://attack.mitre.org/techniques/T1110/) | Suspected |
| PowerShell and command shell | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) and [T1059.003](https://attack.mitre.org/techniques/T1059/003/) | Execution observed |
| Group and trust queries | [T1069.002 · Domain Groups](https://attack.mitre.org/techniques/T1069/002/) and [T1482 · Domain Trust Discovery](https://attack.mitre.org/techniques/T1482/) | Commands observed |
| Account listing | [T1087 · Account Discovery](https://attack.mitre.org/techniques/T1087/) | Command observed |
| Possible reset attempts | [T1098 · Account Manipulation](https://attack.mitre.org/techniques/T1098/) | Intent and outcome unverified |

## Tier 2 handoff

1. Verify the existing benign classification against approved testing and maintenance records. Confirm the server role and access authorization.
2. Preserve logs and coordinate termination of unauthorized sessions and credential protection under the response playbook.
3. Review Event 4724 outcomes and directory change history on relevant domain controllers. Prioritize the domain’s Kerberos service account and check privileged group changes.
4. Investigate the audit coverage gap and search other hosts for the same source and account.

**Scope:** This is a sanitized training case. The 30-minute target was a practice goal. No response action or SLA completion time was verified. Raw logs, screenshots and identifying account details are excluded.
