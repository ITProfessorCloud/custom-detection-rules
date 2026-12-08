# Digital Shadows

2 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Digital%20Shadows/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Digital Shadows Incident Creation for exclude-app | Medium | every 5 minutes | [`digital-shadows-incident-creation-for-exclude-app.json`](digital-shadows-incident-creation-for-exclude-app.json) |
| Digital Shadows Incident Creation for include-app | Medium | every 5 minutes | [`digital-shadows-incident-creation-for-include-app.json`](digital-shadows-incident-creation-for-include-app.json) |
