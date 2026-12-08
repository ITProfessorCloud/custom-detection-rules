# Infoblox NIOS

2 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Infoblox%20NIOS/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Excessive NXDOMAIN DNS Queries | Medium | every hour | [`excessive-nxdomain-dns-queries.json`](excessive-nxdomain-dns-queries.json) |
| Potential DHCP Starvation Attack | Medium | every hour | [`potential-dhcp-starvation-attack.json`](potential-dhcp-starvation-attack.json) |
