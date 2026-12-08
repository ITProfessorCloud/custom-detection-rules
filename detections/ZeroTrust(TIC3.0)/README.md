# ZeroTrust(TIC3.0)

1 rule, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/ZeroTrust(TIC3.0)/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| ZeroTrust(TIC3.0) Control Assessment Posture Change | Medium | every day | [`zerotrust-tic3-0-control-assessment-posture-change.json`](zerotrust-tic3-0-control-assessment-posture-change.json) |
