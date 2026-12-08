# PolySwarm

2 rules, ready for Defender. 1 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#polyswarm).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/PolySwarm/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| PolySwarm high-confidence hunt hit | Medium | every hour | [`polyswarm-high-confidence-hunt-hit.json`](polyswarm-high-confidence-hunt-hit.json) |
| PolySwarm sandbox detonation malicious | High | every 15 minutes | [`polyswarm-sandbox-detonation-malicious.json`](polyswarm-sandbox-detonation-malicious.json) |

## Good to know

- **PolySwarm high-confidence hunt hit**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
