# Microsoft Entra ID Protection

1 rule, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Microsoft%20Entra%20ID%20Protection/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Correlate Unfamiliar sign-in properties & atypical travel alerts | High | every day | [`correlate-unfamiliar-sign-in-properties-atypical-travel-alerts.json`](correlate-unfamiliar-sign-in-properties-atypical-travel-alerts.json) |
