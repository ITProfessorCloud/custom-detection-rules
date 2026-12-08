# Lumen Defender Threat Feed

7 rules, ready for Defender. 1 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#lumen-defender-threat-feed).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Lumen%20Defender%20Threat%20Feed/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Lumen TI domain in DnsEvents | Medium | every 4 hours | [`lumen-ti-domain-in-dnsevents.json`](lumen-ti-domain-in-dnsevents.json) |
| Lumen TI IPAddress in CommonSecurityLog | Medium | every 4 hours | [`lumen-ti-ipaddress-in-commonsecuritylog.json`](lumen-ti-ipaddress-in-commonsecuritylog.json) |
| Lumen TI IPAddress in IdentityLogonEvents | Medium | every 4 hours | [`lumen-ti-ipaddress-in-identitylogonevents.json`](lumen-ti-ipaddress-in-identitylogonevents.json) |
| Lumen TI IPAddress in OfficeActivity | Medium | every 4 hours | [`lumen-ti-ipaddress-in-officeactivity.json`](lumen-ti-ipaddress-in-officeactivity.json) |
| Lumen TI IPAddress in SecurityEvents | Medium | every 4 hours | [`lumen-ti-ipaddress-in-securityevents.json`](lumen-ti-ipaddress-in-securityevents.json) |
| Lumen TI IPAddress in SigninLogs | Medium | every 4 hours | [`lumen-ti-ipaddress-in-signinlogs.json`](lumen-ti-ipaddress-in-signinlogs.json) |
| Lumen TI IPAddress in WindowsEvents | Medium | every 4 hours | [`lumen-ti-ipaddress-in-windowsevents.json`](lumen-ti-ipaddress-in-windowsevents.json) |
