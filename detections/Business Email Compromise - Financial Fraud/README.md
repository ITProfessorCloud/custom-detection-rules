# Business Email Compromise - Financial Fraud

6 rules, ready for Defender. 1 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#business-email-compromise---financial-fraud).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Business%20Email%20Compromise%20-%20Financial%20Fraud/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Authentication Method Changed for Privileged Account | High | every 2 hours | [`authentication-method-changed-for-privileged-account.json`](authentication-method-changed-for-privileged-account.json) |
| Malicious BEC Inbox Rule | Medium | every day | [`malicious-bec-inbox-rule.json`](malicious-bec-inbox-rule.json) |
| Privileged Account Permissions Changed | Medium | every day | [`privileged-account-permissions-changed.json`](privileged-account-permissions-changed.json) |
| Suspicious access of BEC related documents | Medium | every day | [`suspicious-access-of-bec-related-documents.json`](suspicious-access-of-bec-related-documents.json) |
| Suspicious access of BEC related documents in AWS S3 buckets | Medium | every day | [`suspicious-access-of-bec-related-documents-in-aws-s3-buckets.json`](suspicious-access-of-bec-related-documents-in-aws-s3-buckets.json) |
| User Added to Admin Role | Low | every day | [`user-added-to-admin-role.json`](user-added-to-admin-role.json) |
