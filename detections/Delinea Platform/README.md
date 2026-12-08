# Delinea Platform

6 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Delinea%20Platform/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Delinea - Bulk secret export / access | Medium | every 30 minutes | [`delinea-bulk-secret-export-access.json`](delinea-bulk-secret-export-access.json) |
| Delinea - Failed authentication spike (single account) | Medium | every 15 minutes | [`delinea-failed-authentication-spike-single-account.json`](delinea-failed-authentication-spike-single-account.json) |
| Delinea - Platform configuration change | Medium | every hour | [`delinea-platform-configuration-change.json`](delinea-platform-configuration-change.json) |
| Delinea - Privilege escalation detected (role / permission changes) | High | every hour | [`delinea-privilege-escalation-detected-role-permission-changes.json`](delinea-privilege-escalation-detected-role-permission-changes.json) |
| Delinea - Privileged account access anomaly (secret-access volume vs baseline) | Medium | every day | [`delinea-privileged-account-access-anomaly-secret-access-volume-v.json`](delinea-privileged-account-access-anomaly-secret-access-volume-v.json) |
| Delinea - Sensitive secret accessed by new user (first access in 14 days) | High | every hour | [`delinea-sensitive-secret-accessed-by-new-user-first-access-in-14.json`](delinea-sensitive-secret-accessed-by-new-user-first-access-in-14.json) |
