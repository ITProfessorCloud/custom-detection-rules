# ZeroFox

4 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/ZeroFox/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| ZeroFox Alerts - High Severity Alerts | High | every 5 minutes | [`zerofox-alerts-high-severity-alerts.json`](zerofox-alerts-high-severity-alerts.json) |
| ZeroFox Alerts - Informational Severity Alerts | Informational | every 5 minutes | [`zerofox-alerts-informational-severity-alerts.json`](zerofox-alerts-informational-severity-alerts.json) |
| ZeroFox Alerts - Low Severity Alerts | Low | every 5 minutes | [`zerofox-alerts-low-severity-alerts.json`](zerofox-alerts-low-severity-alerts.json) |
| ZeroFox Alerts - Medium Severity Alerts | Medium | every 5 minutes | [`zerofox-alerts-medium-severity-alerts.json`](zerofox-alerts-medium-severity-alerts.json) |
