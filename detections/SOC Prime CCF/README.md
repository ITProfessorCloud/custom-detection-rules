# SOC Prime CCF

3 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/SOC%20Prime%20CCF/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Deleted a Custom Field Mapping profile | Medium | every hour | [`deleted-a-custom-field-mapping-profile.json`](deleted-a-custom-field-mapping-profile.json) |
| Deleted a Tenant | Medium | every hour | [`deleted-a-tenant.json`](deleted-a-tenant.json) |
| Successful logins to SOC Prime platform from bad IP addresses | Medium | every hour | [`successful-logins-to-soc-prime-platform-from-bad-ip-addresses.json`](successful-logins-to-soc-prime-platform-from-bad-ip-addresses.json) |

## Good to know

- **Successful logins to SOC Prime platform from bad IP addresses**: It reads a Sentinel watchlist. No watchlist, and the test fails and skips it.
