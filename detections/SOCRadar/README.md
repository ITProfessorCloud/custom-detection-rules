# SOCRadar

3 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/SOCRadar/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| SOCRadar Alarm Volume Spike | Medium | every hour | [`socradar-alarm-volume-spike.json`](socradar-alarm-volume-spike.json) |
| SOCRadar High or Critical Severity Alarm | High | every 15 minutes | [`socradar-high-or-critical-severity-alarm.json`](socradar-high-or-critical-severity-alarm.json) |
| SOCRadar Unsynced Closed Incident | Low | every hour | [`socradar-unsynced-closed-incident.json`](socradar-unsynced-closed-incident.json) |

## Good to know

- **SOCRadar Alarm Volume Spike**: The alert’s user comes from `AccountName`. Sentinel didn’t map one, so the converter picked the obvious column.
