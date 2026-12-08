# Cisco ISE

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Cisco%20ISE/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| CiscoISE - Command executed with the highest privileges from new IP | Medium | every 5 minutes | [`ciscoise-command-executed-with-the-highest-privileges-from-new-i.json`](ciscoise-command-executed-with-the-highest-privileges-from-new-i.json) |
| CiscoISE - Attempt to delete local store logs | Medium | every 5 minutes | [`ciscoise-attempt-to-delete-local-store-logs.json`](ciscoise-attempt-to-delete-local-store-logs.json) |
| CiscoISE - Backup failed | Medium | every 3 hours | [`ciscoise-backup-failed.json`](ciscoise-backup-failed.json) |
| CiscoISE - Certificate has expired | Medium | every hour | [`ciscoise-certificate-has-expired.json`](ciscoise-certificate-has-expired.json) |
| CiscoISE - Command executed with the highest privileges by new user | Medium | every 5 minutes | [`ciscoise-command-executed-with-the-highest-privileges-by-new-use.json`](ciscoise-command-executed-with-the-highest-privileges-by-new-use.json) |
| CiscoISE - Device changed IP in last 24 hours | Medium | every hour | [`ciscoise-device-changed-ip-in-last-24-hours.json`](ciscoise-device-changed-ip-in-last-24-hours.json) |
| CiscoISE - Device PostureStatus changed to non-compliant | Medium | every 15 minutes | [`ciscoise-device-posturestatus-changed-to-non-compliant.json`](ciscoise-device-posturestatus-changed-to-non-compliant.json) |
| CiscoISE - ISE administrator password has been reset | Medium | every 5 minutes | [`ciscoise-ise-administrator-password-has-been-reset.json`](ciscoise-ise-administrator-password-has-been-reset.json) |
| CiscoISE - Log collector was suspended | Medium | every 10 minutes | [`ciscoise-log-collector-was-suspended.json`](ciscoise-log-collector-was-suspended.json) |
| CiscoISE - Log files deleted | Medium | every 5 minutes | [`ciscoise-log-files-deleted.json`](ciscoise-log-files-deleted.json) |
