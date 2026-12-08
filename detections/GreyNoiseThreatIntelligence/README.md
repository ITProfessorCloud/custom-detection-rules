# GreyNoiseThreatIntelligence

5 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/GreyNoiseThreatIntelligence/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| GreyNoise TI Map IP Entity to CommonSecurityLog | Medium | every 4 hours | [`greynoise-ti-map-ip-entity-to-commonsecuritylog.json`](greynoise-ti-map-ip-entity-to-commonsecuritylog.json) |
| GreyNoise TI Map IP Entity to DnsEvents | Medium | every hour | [`greynoise-ti-map-ip-entity-to-dnsevents.json`](greynoise-ti-map-ip-entity-to-dnsevents.json) |
| GreyNoise TI map IP entity to Network Session Events (ASIM Network Session schema) | Medium | every hour | [`greynoise-ti-map-ip-entity-to-network-session-events-asim-networ.json`](greynoise-ti-map-ip-entity-to-network-session-events-asim-networ.json) |
| GreyNoise TI map IP entity to OfficeActivity | Medium | every hour | [`greynoise-ti-map-ip-entity-to-officeactivity.json`](greynoise-ti-map-ip-entity-to-officeactivity.json) |
| GreyNoise TI Map IP Entity to SigninLogs | Medium | every hour | [`greynoise-ti-map-ip-entity-to-signinlogs.json`](greynoise-ti-map-ip-entity-to-signinlogs.json) |
