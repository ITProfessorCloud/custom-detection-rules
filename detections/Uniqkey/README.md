# Uniqkey

8 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Uniqkey/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Uniqkey - Credential export from newly created account | Medium | every hour | [`uniqkey-credential-export-from-newly-created-account.json`](uniqkey-credential-export-from-newly-created-account.json) |
| Uniqkey - Data export activity | Medium | every hour | [`uniqkey-data-export-activity.json`](uniqkey-data-export-activity.json) |
| Uniqkey - Departing employee credential export | High | every hour | [`uniqkey-departing-employee-credential-export.json`](uniqkey-departing-employee-credential-export.json) |
| Uniqkey - Excessive credential access | Medium | every hour | [`uniqkey-excessive-credential-access.json`](uniqkey-excessive-credential-access.json) |
| Uniqkey - Platform threat detection | High | every hour | [`uniqkey-platform-threat-detection.json`](uniqkey-platform-threat-detection.json) |
| Uniqkey - Security policy change | Medium | every hour | [`uniqkey-security-policy-change.json`](uniqkey-security-policy-change.json) |
| Uniqkey - Self-granted privilege or access change | Medium | every hour | [`uniqkey-self-granted-privilege-or-access-change.json`](uniqkey-self-granted-privilege-or-access-change.json) |
| Uniqkey - Sign-in from unfamiliar IP address | Low | every hour | [`uniqkey-sign-in-from-unfamiliar-ip-address.json`](uniqkey-sign-in-from-unfamiliar-ip-address.json) |
