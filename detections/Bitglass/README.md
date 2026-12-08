# Bitglass

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Bitglass/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Bitglass - Impossible travel distance | Medium | every hour | [`bitglass-impossible-travel-distance.json`](bitglass-impossible-travel-distance.json) |
| Bitglass - Login from new device | Medium | every hour | [`bitglass-login-from-new-device.json`](bitglass-login-from-new-device.json) |
| Bitglass - Multiple failed logins | High | every hour | [`bitglass-multiple-failed-logins.json`](bitglass-multiple-failed-logins.json) |
| Bitglass - Multiple files shared with external entity | Medium | every hour | [`bitglass-multiple-files-shared-with-external-entity.json`](bitglass-multiple-files-shared-with-external-entity.json) |
| Bitglass - New admin user | Medium | every hour | [`bitglass-new-admin-user.json`](bitglass-new-admin-user.json) |
| Bitglass - New risky user | High | every hour | [`bitglass-new-risky-user.json`](bitglass-new-risky-user.json) |
| Bitglass - Suspicious file uploads | High | every hour | [`bitglass-suspicious-file-uploads.json`](bitglass-suspicious-file-uploads.json) |
| Bitglass - The SmartEdge endpoint agent was uninstalled | Medium | every hour | [`bitglass-the-smartedge-endpoint-agent-was-uninstalled.json`](bitglass-the-smartedge-endpoint-agent-was-uninstalled.json) |
| Bitglass - User Agent string has changed for user | Medium | every hour | [`bitglass-user-agent-string-has-changed-for-user.json`](bitglass-user-agent-string-has-changed-for-user.json) |
| Bitglass - User login from new geo location | Medium | every hour | [`bitglass-user-login-from-new-geo-location.json`](bitglass-user-login-from-new-geo-location.json) |
