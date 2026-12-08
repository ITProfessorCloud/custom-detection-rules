# Radiflow

8 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Radiflow/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Radiflow - Exploit Detected | High | every hour | [`radiflow-exploit-detected.json`](radiflow-exploit-detected.json) |
| Radiflow - Network Scanning Detected | High | every hour | [`radiflow-network-scanning-detected.json`](radiflow-network-scanning-detected.json) |
| Radiflow - New Activity Detected | Medium | every hour | [`radiflow-new-activity-detected.json`](radiflow-new-activity-detected.json) |
| Radiflow - Platform Alert | Medium | every hour | [`radiflow-platform-alert.json`](radiflow-platform-alert.json) |
| Radiflow - Policy Violation Detected | Medium | every hour | [`radiflow-policy-violation-detected.json`](radiflow-policy-violation-detected.json) |
| Radiflow - Suspicious Malicious Activity Detected | High | every hour | [`radiflow-suspicious-malicious-activity-detected.json`](radiflow-suspicious-malicious-activity-detected.json) |
| Radiflow - Unauthorized Command in Operational Device | Medium | every hour | [`radiflow-unauthorized-command-in-operational-device.json`](radiflow-unauthorized-command-in-operational-device.json) |
| Radiflow - Unauthorized Internet Access | Medium | every hour | [`radiflow-unauthorized-internet-access.json`](radiflow-unauthorized-internet-access.json) |
