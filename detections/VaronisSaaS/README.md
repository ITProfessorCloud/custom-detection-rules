# VaronisSaaS

4 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/VaronisSaaS/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Varonis - High severity alerts detected | High | every 5 minutes | [`varonis-high-severity-alerts-detected.json`](varonis-high-severity-alerts-detected.json) |
| Varonis - Informational alerts detected | Informational | every 5 minutes | [`varonis-informational-alerts-detected.json`](varonis-informational-alerts-detected.json) |
| Varonis - Low severity alerts detected | Low | every 5 minutes | [`varonis-low-severity-alerts-detected.json`](varonis-low-severity-alerts-detected.json) |
| Varonis - Medium severity alerts detected | Medium | every 5 minutes | [`varonis-medium-severity-alerts-detected.json`](varonis-medium-severity-alerts-detected.json) |
