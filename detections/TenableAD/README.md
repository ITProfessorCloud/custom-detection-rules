# TenableAD

12 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/TenableAD/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Tenable.ad Active Directory attacks pathways | Low | every hour | [`tenable-ad-active-directory-attacks-pathways.json`](tenable-ad-active-directory-attacks-pathways.json) |
| Tenable.ad DCShadow | High | every hour | [`tenable-ad-dcshadow.json`](tenable-ad-dcshadow.json) |
| Tenable.ad DCSync | High | every hour | [`tenable-ad-dcsync.json`](tenable-ad-dcsync.json) |
| Tenable.ad Golden Ticket | High | every hour | [`tenable-ad-golden-ticket.json`](tenable-ad-golden-ticket.json) |
| Tenable.ad Indicators of Attack | Low | every hour | [`tenable-ad-indicators-of-attack.json`](tenable-ad-indicators-of-attack.json) |
| Tenable.ad Indicators of Exposures | Low | every hour | [`tenable-ad-indicators-of-exposures.json`](tenable-ad-indicators-of-exposures.json) |
| Tenable.ad LSASS Memory | High | every hour | [`tenable-ad-lsass-memory.json`](tenable-ad-lsass-memory.json) |
| Tenable.ad Password Guessing | High | every hour | [`tenable-ad-password-guessing.json`](tenable-ad-password-guessing.json) |
| Tenable.ad Password issues | Low | every hour | [`tenable-ad-password-issues.json`](tenable-ad-password-issues.json) |
| Tenable.ad Password Spraying | High | every hour | [`tenable-ad-password-spraying.json`](tenable-ad-password-spraying.json) |
| Tenable.ad privileged accounts issues | Low | every hour | [`tenable-ad-privileged-accounts-issues.json`](tenable-ad-privileged-accounts-issues.json) |
| Tenable.ad user accounts issues | Low | every hour | [`tenable-ad-user-accounts-issues.json`](tenable-ad-user-accounts-issues.json) |
