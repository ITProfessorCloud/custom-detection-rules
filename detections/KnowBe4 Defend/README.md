# KnowBe4 Defend

1 rule, ready for Defender. 1 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#knowbe4-defend).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/KnowBe4%20Defend/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| KnowBe4 Defend - Dangerous Link Click | Medium | every 30 minutes | [`knowbe4-defend-dangerous-link-click.json`](knowbe4-defend-dangerous-link-click.json) |
