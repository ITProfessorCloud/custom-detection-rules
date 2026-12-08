# Squadra Technologies SecRmm

1 rule, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Squadra%20Technologies%20SecRmm/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Removable storage ONLINE event from secRMM | High | every 5 minutes | [`removable-storage-online-event-from-secrmm.json`](removable-storage-online-event-from-secrmm.json) |

## Good to know

- **Removable storage ONLINE event from secRMM**: It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
