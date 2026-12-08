# Box

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Box/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Box - Abnormal user activity | Medium | every hour | [`box-abnormal-user-activity.json`](box-abnormal-user-activity.json) |
| Box - Executable file in folder | Medium | every hour | [`box-executable-file-in-folder.json`](box-executable-file-in-folder.json) |
| Box - File containing sensitive data | Medium | every hour | [`box-file-containing-sensitive-data.json`](box-file-containing-sensitive-data.json) |
| Box - Forbidden file type downloaded | Medium | every hour | [`box-forbidden-file-type-downloaded.json`](box-forbidden-file-type-downloaded.json) |
| Box - Inactive user login | Medium | every hour | [`box-inactive-user-login.json`](box-inactive-user-login.json) |
| Box - Item shared to external entity | Medium | every hour | [`box-item-shared-to-external-entity.json`](box-item-shared-to-external-entity.json) |
| Box - Many items deleted by user | Medium | every hour | [`box-many-items-deleted-by-user.json`](box-many-items-deleted-by-user.json) |
| Box - New external user | Medium | every hour | [`box-new-external-user.json`](box-new-external-user.json) |
| Box - User logged in as admin | Medium | every hour | [`box-user-logged-in-as-admin.json`](box-user-logged-in-as-admin.json) |
| Box - User role changed to owner | Medium | every hour | [`box-user-role-changed-to-owner.json`](box-user-role-changed-to-owner.json) |
