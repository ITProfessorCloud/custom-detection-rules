# Microsoft Purview

2 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Microsoft%20Purview/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Sensitive Data Discovered in the Last 24 Hours | Informational | every day | [`sensitive-data-discovered-in-the-last-24-hours.json`](sensitive-data-discovered-in-the-last-24-hours.json) |
| Sensitive Data Discovered in the Last 24 Hours - Customized | Informational | every day | [`sensitive-data-discovered-in-the-last-24-hours-customized.json`](sensitive-data-discovered-in-the-last-24-hours-customized.json) |
