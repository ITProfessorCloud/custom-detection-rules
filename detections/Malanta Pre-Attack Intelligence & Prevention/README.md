# Malanta Pre-Attack Intelligence & Prevention

1 rule, ready for Defender. 7 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#malanta-pre-attack-intelligence--prevention).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Malanta%20Pre-Attack%20Intelligence%20%26%20Prevention/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Malanta - IoPA contact not blocked within 24 hours | Medium | every hour | [`malanta-iopa-contact-not-blocked-within-24-hours.json`](malanta-iopa-contact-not-blocked-within-24-hours.json) |
