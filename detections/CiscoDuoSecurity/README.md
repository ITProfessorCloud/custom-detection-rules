# CiscoDuoSecurity

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/CiscoDuoSecurity/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Cisco Duo - AD sync failed | Medium | every hour | [`cisco-duo-ad-sync-failed.json`](cisco-duo-ad-sync-failed.json) |
| Cisco Duo - Admin password reset | High | every hour | [`cisco-duo-admin-password-reset.json`](cisco-duo-admin-password-reset.json) |
| Cisco Duo - Admin user created | Medium | every hour | [`cisco-duo-admin-user-created.json`](cisco-duo-admin-user-created.json) |
| Cisco Duo - Admin user deleted | Medium | every hour | [`cisco-duo-admin-user-deleted.json`](cisco-duo-admin-user-deleted.json) |
| Cisco Duo - Authentication device new location | Medium | every hour | [`cisco-duo-authentication-device-new-location.json`](cisco-duo-authentication-device-new-location.json) |
| Cisco Duo - Multiple admin 2FA failures | High | every hour | [`cisco-duo-multiple-admin-2fa-failures.json`](cisco-duo-multiple-admin-2fa-failures.json) |
| Cisco Duo - Multiple user login failures | High | every hour | [`cisco-duo-multiple-user-login-failures.json`](cisco-duo-multiple-user-login-failures.json) |
| Cisco Duo - Multiple users deleted | Medium | every hour | [`cisco-duo-multiple-users-deleted.json`](cisco-duo-multiple-users-deleted.json) |
| Cisco Duo - New access device | Medium | every hour | [`cisco-duo-new-access-device.json`](cisco-duo-new-access-device.json) |
| Cisco Duo - Unexpected authentication factor | Medium | every hour | [`cisco-duo-unexpected-authentication-factor.json`](cisco-duo-unexpected-authentication-factor.json) |
