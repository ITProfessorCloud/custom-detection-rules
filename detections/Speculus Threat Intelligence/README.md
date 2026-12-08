# Speculus Threat Intelligence

2 rules, ready for Defender. 1 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#speculus-threat-intelligence).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Speculus%20Threat%20Intelligence/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Speculus - Network traffic to or from high-risk IP indicator | High | every hour | [`speculus-network-traffic-to-or-from-high-risk-ip-indicator.json`](speculus-network-traffic-to-or-from-high-risk-ip-indicator.json) |
| Speculus - Sign-in attempt from high-risk IP indicator | High | every hour | [`speculus-sign-in-attempt-from-high-risk-ip-indicator.json`](speculus-sign-in-attempt-from-high-risk-ip-indicator.json) |
