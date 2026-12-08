# Pulse Connect Secure

2 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Pulse%20Connect%20Secure/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| PulseConnectSecure - Large Number of Distinct Failed User Logins | Medium | every hour | [`pulseconnectsecure-large-number-of-distinct-failed-user-logins.json`](pulseconnectsecure-large-number-of-distinct-failed-user-logins.json) |
| PulseConnectSecure - Potential Brute Force Attempts | Low | every hour | [`pulseconnectsecure-potential-brute-force-attempts.json`](pulseconnectsecure-potential-brute-force-attempts.json) |
