# HoneyLabs

4 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/HoneyLabs/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| HoneyLabs TI Map IP Entity to CommonSecurityLog | Medium | every hour | [`honeylabs-ti-map-ip-entity-to-commonsecuritylog.json`](honeylabs-ti-map-ip-entity-to-commonsecuritylog.json) |
| HoneyLabs TI Map IP Entity to Network Session (ASIM) | Medium | every hour | [`honeylabs-ti-map-ip-entity-to-network-session-asim.json`](honeylabs-ti-map-ip-entity-to-network-session-asim.json) |
| HoneyLabs TI Map IP Entity to SigninLogs | Medium | every hour | [`honeylabs-ti-map-ip-entity-to-signinlogs.json`](honeylabs-ti-map-ip-entity-to-signinlogs.json) |
| HoneyLabs TI Map URL Entity to CommonSecurityLog | High | every hour | [`honeylabs-ti-map-url-entity-to-commonsecuritylog.json`](honeylabs-ti-map-url-entity-to-commonsecuritylog.json) |
