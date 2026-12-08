# Valence Security

1 rule, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Valence%20Security/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Valence Security Alerts | High | every 5 minutes | [`valence-security-alerts.json`](valence-security-alerts.json) |

## Good to know

- **Valence Security Alerts**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
