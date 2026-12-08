# GoogleWorkspaceReports

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/GoogleWorkspaceReports/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| GWorkspace - Admin permissions granted | High | every hour | [`gworkspace-admin-permissions-granted.json`](gworkspace-admin-permissions-granted.json) |
| GWorkspace - Alert events | High | every hour | [`gworkspace-alert-events.json`](gworkspace-alert-events.json) |
| GWorkspace - An Outbound Relay has been added to a G Suite Domain | Medium | every hour | [`gworkspace-an-outbound-relay-has-been-added-to-a-g-suite-domain.json`](gworkspace-an-outbound-relay-has-been-added-to-a-g-suite-domain.json) |
| GWorkspace - API Access Granted | Medium | every hour | [`gworkspace-api-access-granted.json`](gworkspace-api-access-granted.json) |
| GWorkspace - Multiple user agents for single source | Medium | every hour | [`gworkspace-multiple-user-agents-for-single-source.json`](gworkspace-multiple-user-agents-for-single-source.json) |
| GWorkspace - Possible brute force attack | Medium | every hour | [`gworkspace-possible-brute-force-attack.json`](gworkspace-possible-brute-force-attack.json) |
| GWorkspace - Possible maldoc file name in Google drive | Medium | every hour | [`gworkspace-possible-maldoc-file-name-in-google-drive.json`](gworkspace-possible-maldoc-file-name-in-google-drive.json) |
| GWorkspace - Two-step authentification disabled for a user | Medium | every hour | [`gworkspace-two-step-authentification-disabled-for-a-user.json`](gworkspace-two-step-authentification-disabled-for-a-user.json) |
| GWorkspace - Unexpected OS update | Medium | every hour | [`gworkspace-unexpected-os-update.json`](gworkspace-unexpected-os-update.json) |
| GWorkspace - User access has been changed | Low | every hour | [`gworkspace-user-access-has-been-changed.json`](gworkspace-user-access-has-been-changed.json) |
