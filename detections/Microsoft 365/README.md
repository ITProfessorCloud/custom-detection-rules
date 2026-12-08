# Microsoft 365

13 rules, ready for Defender. 2 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#microsoft-365).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Microsoft%20365/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Accessed files shared by temporary external user | Low | every hour | [`accessed-files-shared-by-temporary-external-user.json`](accessed-files-shared-by-temporary-external-user.json) |
| Exchange AuditLog Disabled | Medium | every day | [`exchange-auditlog-disabled.json`](exchange-auditlog-disabled.json) |
| Exchange workflow MailItemsAccessed operation anomaly | Medium | every day | [`exchange-workflow-mailitemsaccessed-operation-anomaly.json`](exchange-workflow-mailitemsaccessed-operation-anomaly.json) |
| External user added and removed in short timeframe | Low | every hour | [`external-user-added-and-removed-in-short-timeframe.json`](external-user-added-and-removed-in-short-timeframe.json) |
| Mail redirect via ExO transport rule | Medium | every hour | [`mail-redirect-via-exo-transport-rule.json`](mail-redirect-via-exo-transport-rule.json) |
| Malicious Inbox Rule | Medium | every day | [`malicious-inbox-rule.json`](malicious-inbox-rule.json) |
| Multiple Teams deleted by a single user | Low | every day | [`multiple-teams-deleted-by-a-single-user.json`](multiple-teams-deleted-by-a-single-user.json) |
| Office Policy Tampering | Medium | every day | [`office-policy-tampering.json`](office-policy-tampering.json) |
| Office365 Sharepoint File transfer above threshold | Medium | every 15 minutes | [`office365-sharepoint-file-transfer-above-threshold.json`](office365-sharepoint-file-transfer-above-threshold.json) |
| Office365 Sharepoint File transfer Folders above threshold | Medium | every 15 minutes | [`office365-sharepoint-file-transfer-folders-above-threshold.json`](office365-sharepoint-file-transfer-folders-above-threshold.json) |
| Rare and potentially high-risk Office operations | Low | every day | [`rare-and-potentially-high-risk-office-operations.json`](rare-and-potentially-high-risk-office-operations.json) |
| SharePointFileOperation via devices with previously unseen user agents | Medium | every day | [`sharepointfileoperation-via-devices-with-previously-unseen-user.json`](sharepointfileoperation-via-devices-with-previously-unseen-user.json) |
| SharePointFileOperation via previously unseen IPs | Medium | every day | [`sharepointfileoperation-via-previously-unseen-ips.json`](sharepointfileoperation-via-previously-unseen-ips.json) |
