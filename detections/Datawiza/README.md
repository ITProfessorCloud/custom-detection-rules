# Datawiza

1 rule, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Datawiza/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Datawiza - massive errors detected | Medium | every 10 minutes | [`datawiza-massive-errors-detected.json`](datawiza-massive-errors-detected.json) |

## Good to know

- **Datawiza - massive errors detected**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
