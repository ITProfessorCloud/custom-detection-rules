# Infoblox Cloud Data Connector

8 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Infoblox%20Cloud%20Data%20Connector/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Infoblox - Data Exfiltration Attack | Medium | every hour | [`infoblox-data-exfiltration-attack.json`](infoblox-data-exfiltration-attack.json) |
| Infoblox - High Threat Level Query Not Blocked Detected | Medium | every hour | [`infoblox-high-threat-level-query-not-blocked-detected.json`](infoblox-high-threat-level-query-not-blocked-detected.json) |
| Infoblox - Many High Threat Level Queries From Single Host Detected | Medium | every hour | [`infoblox-many-high-threat-level-queries-from-single-host-detecte.json`](infoblox-many-high-threat-level-queries-from-single-host-detecte.json) |
| Infoblox - Many High Threat Level Single Query Detected | Medium | every hour | [`infoblox-many-high-threat-level-single-query-detected.json`](infoblox-many-high-threat-level-single-query-detected.json) |
| Infoblox - Many NXDOMAIN DNS Responses Detected | Medium | every hour | [`infoblox-many-nxdomain-dns-responses-detected.json`](infoblox-many-nxdomain-dns-responses-detected.json) |
| Infoblox - TI - CommonSecurityLog Match Found - MalwareC2 | Medium | every hour | [`infoblox-ti-commonsecuritylog-match-found-malwarec2.json`](infoblox-ti-commonsecuritylog-match-found-malwarec2.json) |
| Infoblox - TI - InfobloxCDC Match Found - Lookalike Domains | Medium | every hour | [`infoblox-ti-infobloxcdc-match-found-lookalike-domains.json`](infoblox-ti-infobloxcdc-match-found-lookalike-domains.json) |
| Infoblox - TI - Syslog Match Found - URL | Medium | every hour | [`infoblox-ti-syslog-match-found-url.json`](infoblox-ti-syslog-match-found-url.json) |
