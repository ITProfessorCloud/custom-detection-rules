# Visa Threat Intelligence (VTI)

2 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Visa%20Threat%20Intelligence%20(VTI)/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| VTI - High Severity Domain Collision Detection | High | every hour | [`vti-high-severity-domain-collision-detection.json`](vti-high-severity-domain-collision-detection.json) |
| VTI - High Severity SHA1 Collision Detection | High | every hour | [`vti-high-severity-sha1-collision-detection.json`](vti-high-severity-sha1-collision-detection.json) |
