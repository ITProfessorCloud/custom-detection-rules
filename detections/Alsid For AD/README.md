# Alsid For AD

12 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Alsid%20For%20AD/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Alsid Active Directory attacks pathways | Low | every hour | [`alsid-active-directory-attacks-pathways.json`](alsid-active-directory-attacks-pathways.json) |
| Alsid DCShadow | High | every hour | [`alsid-dcshadow.json`](alsid-dcshadow.json) |
| Alsid DCSync | High | every hour | [`alsid-dcsync.json`](alsid-dcsync.json) |
| Alsid Golden Ticket | High | every hour | [`alsid-golden-ticket.json`](alsid-golden-ticket.json) |
| Alsid Indicators of Attack | Low | every hour | [`alsid-indicators-of-attack.json`](alsid-indicators-of-attack.json) |
| Alsid Indicators of Exposures | Low | every hour | [`alsid-indicators-of-exposures.json`](alsid-indicators-of-exposures.json) |
| Alsid LSASS Memory | High | every hour | [`alsid-lsass-memory.json`](alsid-lsass-memory.json) |
| Alsid Password Guessing | High | every hour | [`alsid-password-guessing.json`](alsid-password-guessing.json) |
| Alsid Password issues | Low | every hour | [`alsid-password-issues.json`](alsid-password-issues.json) |
| Alsid Password Spraying | High | every hour | [`alsid-password-spraying.json`](alsid-password-spraying.json) |
| Alsid privileged accounts issues | Low | every hour | [`alsid-privileged-accounts-issues.json`](alsid-privileged-accounts-issues.json) |
| Alsid user accounts issues | Low | every hour | [`alsid-user-accounts-issues.json`](alsid-user-accounts-issues.json) |
