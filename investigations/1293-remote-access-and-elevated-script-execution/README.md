# Incident 1293 | Remote access and elevated script execution

**MYDFIR community lab · Microsoft Defender XDR · SOC Tier 1 triage**

[Read the full 14-page case study with 23 evidence screenshots](./Incident_1293_SOC_Triage_Case_Study.pdf)

## Investigation overview

I investigated five correlated alerts on `mts-contractorpc1` from October 7–9, 2026. My goal was to distinguish routine Microsoft maintenance from suspicious execution, correlate authentication and endpoint telemetry, and determine when to escalate.

**Recommended verdict:** High severity — suspected endpoint compromise; true-positive suspicious execution. Authorization, malicious intent, and successful containment were not independently established.

## How I reached the verdict

1. **Validate the alerts.** Two RunOnce modifications were consistent with legitimate Microsoft Edge and WebView2 update cleanup. I did not classify those changes as malicious persistence.
2. **Correlate the timeline.** Successful remote interactive logons were correlated with external source IPs. On October 8 at 06:00:29, the administrator desktop received a new `Tools.bat` file, with remote-session context attributed to an earlier external session.
3. **Confirm execution and elevation.** CMD first ran the script with medium integrity; PowerShell requested elevation, and a new CMD process with high integrity and a full token followed at 06:00:36 — 15 seconds after the second remote logon.
4. **Assess follow-on activity.** Registry deletion and WMIC commands followed. The execution was observed, but successful changes, security impairment, process termination, and lateral movement were not established.
5. **Respond.** I recommended prompt escalation, isolation under the approved playbook, credential protection, evidence preservation and scope validation. Action Center showed skipped isolation actions, so successful endpoint containment remained unverified.

## Tools and skills

- Microsoft Defender XDR Advanced Hunting (KQL)
- Remote-session and process-token correlation
- File, registry, and process telemetry
- VirusTotal and AbuseIPDB reputation analysis
- MITRE ATT&CK mapping, incident reporting and containment handoff

## Key lesson

A Microsoft-signed binary or a zero reputation score does not make the activity benign. Correlate the process behavior, timing, remote session, privilege level and context. Document confirmed events separately from inferred attacker intent.

*Educational case study from an authorized simulated lab. The PDF includes original unredacted evidence excerpts, UTC process timestamps and documented limitations. The five-minute challenge is a learning exercise, not a verified SLA measurement.*
