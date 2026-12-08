# Keeper Security

2 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Keeper%20Security/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Keeper Security - Password Changed | Informational | every 5 minutes | [`keeper-security-password-changed.json`](keeper-security-password-changed.json) |
| Keeper Security - User MFA Changed | Informational | every 5 minutes | [`keeper-security-user-mfa-changed.json`](keeper-security-user-mfa-changed.json) |

## Good to know

- **Keeper Security - Password Changed**: It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
- **Keeper Security - User MFA Changed**: It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
