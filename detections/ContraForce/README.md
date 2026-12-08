# ContraForce

3 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/ContraForce/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| ContraForce - Destructive workspace action | High | every 5 minutes | [`contraforce-destructive-workspace-action.json`](contraforce-destructive-workspace-action.json) |
| ContraForce - Machine credential activity | Medium | every 5 minutes | [`contraforce-machine-credential-activity.json`](contraforce-machine-credential-activity.json) |
| ContraForce - Privileged access change | Medium | every 5 minutes | [`contraforce-privileged-access-change.json`](contraforce-privileged-access-change.json) |

## Good to know

- **ContraForce - Destructive workspace action**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **ContraForce - Machine credential activity**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **ContraForce - Privileged access change**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
