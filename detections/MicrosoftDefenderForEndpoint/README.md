# MicrosoftDefenderForEndpoint

1 rule, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/MicrosoftDefenderForEndpoint/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Aqua Blizzard AV hits - Feb 2022 | High | every 3 hours | [`aqua-blizzard-av-hits-feb-2022.json`](aqua-blizzard-av-hits-feb-2022.json) |
