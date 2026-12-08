# Tenable App

12 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Tenable%20App/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| TIE Active Directory attacks pathways | Low | every hour | [`tie-active-directory-attacks-pathways.json`](tie-active-directory-attacks-pathways.json) |
| TIE DCShadow | High | every hour | [`tie-dcshadow.json`](tie-dcshadow.json) |
| TIE DCSync | High | every hour | [`tie-dcsync.json`](tie-dcsync.json) |
| TIE Golden Ticket | High | every hour | [`tie-golden-ticket.json`](tie-golden-ticket.json) |
| TIE Indicators of Attack | Low | every hour | [`tie-indicators-of-attack.json`](tie-indicators-of-attack.json) |
| TIE Indicators of Exposures | Low | every hour | [`tie-indicators-of-exposures.json`](tie-indicators-of-exposures.json) |
| TIE LSASS Memory | High | every hour | [`tie-lsass-memory.json`](tie-lsass-memory.json) |
| TIE Password Guessing | High | every hour | [`tie-password-guessing.json`](tie-password-guessing.json) |
| TIE Password issues | Low | every hour | [`tie-password-issues.json`](tie-password-issues.json) |
| TIE Password Spraying | High | every hour | [`tie-password-spraying.json`](tie-password-spraying.json) |
| TIE privileged accounts issues | Low | every hour | [`tie-privileged-accounts-issues.json`](tie-privileged-accounts-issues.json) |
| TIE user accounts issues | Low | every hour | [`tie-user-accounts-issues.json`](tie-user-accounts-issues.json) |
