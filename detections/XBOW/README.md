# XBOW

4 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/XBOW/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| XbowCriticalHighFindings | High | every 30 minutes | [`xbowcriticalhighfindings.json`](xbowcriticalhighfindings.json) |
| XbowLowFindings | Low | every hour | [`xbowlowfindings.json`](xbowlowfindings.json) |
| XbowMediumFindings | Medium | every 30 minutes | [`xbowmediumfindings.json`](xbowmediumfindings.json) |
| XbowNewAssetDiscovered | Medium | every 30 minutes | [`xbownewassetdiscovered.json`](xbownewassetdiscovered.json) |
