# PulumiCloudAuditLogs

3 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/PulumiCloudAuditLogs/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Pulumi Cloud - Excessive authentication failures | Medium | every hour | [`pulumi-cloud-excessive-authentication-failures.json`](pulumi-cloud-excessive-authentication-failures.json) |
| Pulumi Cloud - Organization membership change | Low | every hour | [`pulumi-cloud-organization-membership-change.json`](pulumi-cloud-organization-membership-change.json) |
| Pulumi Cloud - Stack deleted | Medium | every hour | [`pulumi-cloud-stack-deleted.json`](pulumi-cloud-stack-deleted.json) |
