# PRODAFT USTA - IoC Threat Intelligence

3 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/PRODAFT%20USTA%20-%20IoC%20Threat%20Intelligence/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| PRODAFT USTA - TI map Domain to DnsEvents | Medium | every hour | [`prodaft-usta-ti-map-domain-to-dnsevents.json`](prodaft-usta-ti-map-domain-to-dnsevents.json) |
| PRODAFT USTA - TI map File Hash to CommonSecurityLog | Medium | every hour | [`prodaft-usta-ti-map-file-hash-to-commonsecuritylog.json`](prodaft-usta-ti-map-file-hash-to-commonsecuritylog.json) |
| PRODAFT USTA - TI map URL to Syslog | Medium | every hour | [`prodaft-usta-ti-map-url-to-syslog.json`](prodaft-usta-ti-map-url-to-syslog.json) |
