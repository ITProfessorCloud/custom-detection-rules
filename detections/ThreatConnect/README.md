# ThreatConnect

5 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/ThreatConnect/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Threat Connect TI map Domain entity to DnsEvents | Medium | every hour | [`threat-connect-ti-map-domain-entity-to-dnsevents.json`](threat-connect-ti-map-domain-entity-to-dnsevents.json) |
| ThreatConnect TI map Email entity to OfficeActivity | Medium | every hour | [`threatconnect-ti-map-email-entity-to-officeactivity.json`](threatconnect-ti-map-email-entity-to-officeactivity.json) |
| ThreatConnect TI map Email entity to SigninLogs | Medium | every hour | [`threatconnect-ti-map-email-entity-to-signinlogs.json`](threatconnect-ti-map-email-entity-to-signinlogs.json) |
| ThreatConnect TI map IP entity to Network Session Events (ASIM Network Session schema) | Medium | every hour | [`threatconnect-ti-map-ip-entity-to-network-session-events-asim-ne.json`](threatconnect-ti-map-ip-entity-to-network-session-events-asim-ne.json) |
| ThreatConnect TI Map URL Entity to OfficeActivity Data | Medium | every hour | [`threatconnect-ti-map-url-entity-to-officeactivity-data.json`](threatconnect-ti-map-url-entity-to-officeactivity-data.json) |
