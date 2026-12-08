# CTM360

2 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/CTM360/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| CyberBlindSpot - Any Issue Detected | Informational | every 5 minutes | [`cyberblindspot-any-issue-detected.json`](cyberblindspot-any-issue-detected.json) |
| HackerView - Any Issue Detected | Informational | every 5 minutes | [`hackerview-any-issue-detected.json`](hackerview-any-issue-detected.json) |
