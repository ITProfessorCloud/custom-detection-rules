# Zinc Open Source

1 rule, ready for Defender. 1 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#zinc-open-source).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Zinc%20Open%20Source/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| AV detections related to Zinc actors | High | every day | [`av-detections-related-to-zinc-actors.json`](av-detections-related-to-zinc-actors.json) |
