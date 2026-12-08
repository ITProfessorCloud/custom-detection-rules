# SlackAudit

9 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/SlackAudit/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| SlackAudit - Empty User Agent | Low | every day | [`slackaudit-empty-user-agent.json`](slackaudit-empty-user-agent.json) |
| SlackAudit - Multiple archived files uploaded in short period of time | Low | every day | [`slackaudit-multiple-archived-files-uploaded-in-short-period-of-t.json`](slackaudit-multiple-archived-files-uploaded-in-short-period-of-t.json) |
| SlackAudit - Multiple failed logins for user | Medium | every hour | [`slackaudit-multiple-failed-logins-for-user.json`](slackaudit-multiple-failed-logins-for-user.json) |
| SlackAudit - Public link created for file which can contain sensitive information. | Medium | every hour | [`slackaudit-public-link-created-for-file-which-can-contain-sensit.json`](slackaudit-public-link-created-for-file-which-can-contain-sensit.json) |
| SlackAudit - Suspicious file downloaded. | Medium | every hour | [`slackaudit-suspicious-file-downloaded.json`](slackaudit-suspicious-file-downloaded.json) |
| SlackAudit - Unknown User Agent | Low | every day | [`slackaudit-unknown-user-agent.json`](slackaudit-unknown-user-agent.json) |
| SlackAudit - User email linked to account changed. | Medium | every hour | [`slackaudit-user-email-linked-to-account-changed.json`](slackaudit-user-email-linked-to-account-changed.json) |
| SlackAudit - User login after deactivated. | Medium | every hour | [`slackaudit-user-login-after-deactivated.json`](slackaudit-user-login-after-deactivated.json) |
| SlackAudit - User role changed to admin or owner | Low | every hour | [`slackaudit-user-role-changed-to-admin-or-owner.json`](slackaudit-user-role-changed-to-admin-or-owner.json) |

## Good to know

- **SlackAudit - Public link created for file which can contain sensitive information.**: It reads a Sentinel watchlist. No watchlist, and the test fails and skips it.
