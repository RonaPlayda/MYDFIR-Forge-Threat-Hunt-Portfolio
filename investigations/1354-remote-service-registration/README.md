# Incident 1354 | Remote service registration on a domain controller

**MYDFIR lab · Microsoft Defender XDR · Tier 1 triage**

[Read the four-page investigation and review the Defender screenshots](./Incident-1354.pdf)

I classified the attempted attack as a **high-confidence true positive**. The key finding was a remote file write followed by service registration on a domain controller. I recommended immediate escalation and coordinated containment on December 3.

## How I reached the verdict

1. **Escalation.** Defender linked hands-on-keyboard and Impacket alerts to `mts-dc.mts.local`. I would page incident response at this point, before reviewing all 47 alerts.
2. **Validation.** Defender attributed the write of `C:\Windows\WgzOfHko.exe` to System (PID 4). The Microsoft signature applied to the kernel. It said nothing about the new file. The event linking the file to remote address `41[.]209[.]126[.]101` and service `DObJ` was the decisive evidence.
3. **Containment.** Defender recorded a completed account containment action and a skipped disable action. I would verify current access and coordinate domain controller isolation with the Active Directory team. A file block alone cannot establish endpoint isolation.

## What remained open

I would check service start and process creation events to determine whether the payload ran. The December 4 workstation detections warrant separate containment review. The evidence does not establish a path between the hosts.

**30-minute SLA exercise.** I could verify the assignment time. The analyst decision and escalation times were missing, so I left compliance unverified. The evidence export was labeled 2624. I kept its findings separate pending confirmation of the case relationship.

*Public training copy. Analyst contact details and the full account SID are redacted.*