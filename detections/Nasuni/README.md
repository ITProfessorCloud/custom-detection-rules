# Nasuni

2 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Nasuni/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Ransomware Attack Detected | High | every 5 minutes | [`ransomware-attack-detected.json`](ransomware-attack-detected.json) |
| Ransomware Client Blocked | High | every 5 minutes | [`ransomware-client-blocked.json`](ransomware-client-blocked.json) |

## Good to know

- **Ransomware Attack Detected**: The alert’s device comes from `Computer`. Sentinel didn’t map one, so the converter picked the obvious column.
