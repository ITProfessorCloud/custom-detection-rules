# Pure Storage

2 rules, ready for Defender. 1 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#pure-storage).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Pure%20Storage/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| External Fabric Module XFM1 is unhealthy | High | every 5 minutes | [`external-fabric-module-xfm1-is-unhealthy.json`](external-fabric-module-xfm1-is-unhealthy.json) |
| Pure Controller Failed | High | every 5 minutes | [`pure-controller-failed.json`](pure-controller-failed.json) |

## Good to know

- **External Fabric Module XFM1 is unhealthy**: It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
- **Pure Controller Failed**: It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
