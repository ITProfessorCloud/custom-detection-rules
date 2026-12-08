# AtlassianJiraAudit

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/AtlassianJiraAudit/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Jira - Global permission added | Medium | every hour | [`jira-global-permission-added.json`](jira-global-permission-added.json) |
| Jira - New site admin user | High | every hour | [`jira-new-site-admin-user.json`](jira-new-site-admin-user.json) |
| Jira - New user created | Medium | every hour | [`jira-new-user-created.json`](jira-new-user-created.json) |
| Jira - Permission scheme updated | Medium | every hour | [`jira-permission-scheme-updated.json`](jira-permission-scheme-updated.json) |
| Jira - Project roles changed | Medium | every hour | [`jira-project-roles-changed.json`](jira-project-roles-changed.json) |
| Jira - Site admin user password changed | High | every hour | [`jira-site-admin-user-password-changed.json`](jira-site-admin-user-password-changed.json) |
| Jira - User removed from group | Medium | every hour | [`jira-user-removed-from-group.json`](jira-user-removed-from-group.json) |
| Jira - User removed from project | Medium | every hour | [`jira-user-removed-from-project.json`](jira-user-removed-from-project.json) |
| Jira - User's password changed multiple times | High | every hour | [`jira-user-s-password-changed-multiple-times.json`](jira-user-s-password-changed-multiple-times.json) |
| Jira - Workflow scheme copied | Medium | every hour | [`jira-workflow-scheme-copied.json`](jira-workflow-scheme-copied.json) |
