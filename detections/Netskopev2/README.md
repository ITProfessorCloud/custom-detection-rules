# Netskopev2

4 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Netskopev2/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Netskope - High Severity DLP Alert | High | every hour | [`netskope-high-severity-dlp-alert.json`](netskope-high-severity-dlp-alert.json) |
| Netskope - WebTransaction Error Detection | Medium | every 5 minutes | [`netskope-webtransaction-error-detection.json`](netskope-webtransaction-error-detection.json) |
| Netskope Client - Internet Security disabled by user | Medium | every 3 hours | [`netskope-client-internet-security-disabled-by-user.json`](netskope-client-internet-security-disabled-by-user.json) |
| Netskope Client - Private Access disabled by user | Medium | every 3 hours | [`netskope-client-private-access-disabled-by-user.json`](netskope-client-private-access-disabled-by-user.json) |

## Good to know

- **Netskope - WebTransaction Error Detection**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
