# PaloAlto-PAN-OS

5 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/PaloAlto-PAN-OS/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Microsoft COVID-19 file hash indicator matches | Medium | every hour | [`microsoft-covid-19-file-hash-indicator-matches.json`](microsoft-covid-19-file-hash-indicator-matches.json) |
| Palo Alto - possible internal to external port scanning | Low | every hour | [`palo-alto-possible-internal-to-external-port-scanning.json`](palo-alto-possible-internal-to-external-port-scanning.json) |
| Palo Alto - possible nmap scan on with top 100 option | Medium | every 5 minutes | [`palo-alto-possible-nmap-scan-on-with-top-100-option.json`](palo-alto-possible-nmap-scan-on-with-top-100-option.json) |
| Palo Alto - potential beaconing detected | Low | every day | [`palo-alto-potential-beaconing-detected.json`](palo-alto-potential-beaconing-detected.json) |
| Palo Alto Threat signatures from Unusual IP addresses | Medium | every hour | [`palo-alto-threat-signatures-from-unusual-ip-addresses.json`](palo-alto-threat-signatures-from-unusual-ip-addresses.json) |
