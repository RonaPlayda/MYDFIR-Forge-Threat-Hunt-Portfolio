# MYDFIR-Forge-Threat-Hunt-Portfolio

A personal collection of threat hunts, detections, and MITRE ATT&CK–mapped investigations, built while being an active member of the MyDFIR SOC Community.

This repo doubles as a portfolio to showcase your growth as a SOC analyst — demonstrating how you hunt, investigate, and document findings.

## Featured investigations

[Incident 1293 · Remote access and elevated script execution](./investigations/1293-remote-access-and-elevated-script-execution/README.md)

I correlated remote authentication with script creation and confirmed elevated execution within 15 seconds of the second remote logon, while distinguishing legitimate Edge maintenance from suspicious activity.

[Incident 1354 · Remote service registration on a domain controller](./investigations/1354-remote-service-registration/README.md)

I used Defender XDR evidence to identify when to escalate, assess containment and separate service registration from confirmed execution.

[Incident 1305 · RDP and Active Directory discovery](./investigations/1305-possible-logon-breach/README.md)

I correlated remote logons with PowerShell activity and documented why missing audit logs left password reset outcomes unresolved.

📂 Repository Structure

/detection-queries/ → Reusable KQL/SPL queries and detection logic

/hunts/ → Writeups of completed hunts/mini-challenges

/investigations/ → Case reports, modified after community feedback, with screenshots and supporting evidence

📑 Detection Query Template

Each entry should include:

- **Objective**: What the query is designed to find

- **Suspicious Indicators**: What analysts should look for in the results

- **Query**: The detection logic itself

🧩 Hunt Template

Each hunt writeup should follow this format:

- **Technique**: MITRE ATT&CK ID & name

- **Summary**: What the technique is and how attackers use it

- **Detection Strategy**: Relevant log sources and suspicious indicators

- **KQL/SPL**: Queries used in the hunt

- **Triage & Investigation**: What to check first, and when to escalate

- **Mitigation & Remediation**: How to prevent and respond

🧾 Investigations

All investigation reports should:

- Incorporate feedback received from the MyDFIR SOC Community

- Be posted in /investigations/ as a completed case report

- Include supporting evidence such as screenshots, queries, and findings

This section highlights your ability to take feedback, improve, and document investigations — a key SOC skill.

🎯 Purpose

This playbook is designed to demonstrate:

💻 Detection development

🔍 Threat hunting skills

📝 SOC triage & investigations

🗂️ MITRE ATT&CK mapping

Over time, this becomes a portfolio you can showcase in interviews, proving your ability to think, hunt, and communicate like a SOC analyst.
