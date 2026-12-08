# Recorded Future Identity

1 rule, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Recorded%20Future%20Identity/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Recorded Future Identity - Credential Exposure Detected | High | every 5 minutes | [`recorded-future-identity-credential-exposure-detected.json`](recorded-future-identity-credential-exposure-detected.json) |

## Good to know

- **Recorded Future Identity - Credential Exposure Detected**: It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
