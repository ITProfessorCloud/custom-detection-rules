# Zscaler Private Access (ZPA)

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Zscaler%20Private%20Access%20(ZPA)/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Zscaler - Connections by dormant user | High | every hour | [`zscaler-connections-by-dormant-user.json`](zscaler-connections-by-dormant-user.json) |
| Zscaler - Forbidden countries | High | every hour | [`zscaler-forbidden-countries.json`](zscaler-forbidden-countries.json) |
| Zscaler - Shared ZPA session | High | every hour | [`zscaler-shared-zpa-session.json`](zscaler-shared-zpa-session.json) |
| Zscaler - Unexpected event count of rejects by policy | High | every hour | [`zscaler-unexpected-event-count-of-rejects-by-policy.json`](zscaler-unexpected-event-count-of-rejects-by-policy.json) |
| Zscaler - Unexpected update operation | Medium | every hour | [`zscaler-unexpected-update-operation.json`](zscaler-unexpected-update-operation.json) |
| Zscaler - Unexpected ZPA session duration | Medium | every hour | [`zscaler-unexpected-zpa-session-duration.json`](zscaler-unexpected-zpa-session-duration.json) |
| Zscaler - ZPA connections by new user | Medium | every hour | [`zscaler-zpa-connections-by-new-user.json`](zscaler-zpa-connections-by-new-user.json) |
| Zscaler - ZPA connections from new country | Medium | every hour | [`zscaler-zpa-connections-from-new-country.json`](zscaler-zpa-connections-from-new-country.json) |
| Zscaler - ZPA connections from new IP | Medium | every hour | [`zscaler-zpa-connections-from-new-ip.json`](zscaler-zpa-connections-from-new-ip.json) |
| Zscaler - ZPA connections outside operational hours | Medium | every hour | [`zscaler-zpa-connections-outside-operational-hours.json`](zscaler-zpa-connections-outside-operational-hours.json) |

## Good to know

- **Zscaler - Unexpected update operation**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
