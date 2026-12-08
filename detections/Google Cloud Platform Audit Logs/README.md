# Google Cloud Platform Audit Logs

7 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Google%20Cloud%20Platform%20Audit%20Logs/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| GCP Audit Logs - Data Access Logging Exemption Added for Principal | High | every hour | [`gcp-audit-logs-data-access-logging-exemption-added-for-principal.json`](gcp-audit-logs-data-access-logging-exemption-added-for-principal.json) |
| GCP Audit Logs - Detect Bulk VM Snapshot Deletion | High | every 15 minutes | [`gcp-audit-logs-detect-bulk-vm-snapshot-deletion.json`](gcp-audit-logs-detect-bulk-vm-snapshot-deletion.json) |
| GCP Audit Logs - Detect Organization Policy Deletion or Updation | High | every hour | [`gcp-audit-logs-detect-organization-policy-deletion-or-updation.json`](gcp-audit-logs-detect-organization-policy-deletion-or-updation.json) |
| GCP Audit Logs - DNSSEC Disabled on Managed DNS Zone | High | every hour | [`gcp-audit-logs-dnssec-disabled-on-managed-dns-zone.json`](gcp-audit-logs-dnssec-disabled-on-managed-dns-zone.json) |
| GCP Audit Logs - Open Firewall Rule Created or Modified | High | every hour | [`gcp-audit-logs-open-firewall-rule-created-or-modified.json`](gcp-audit-logs-open-firewall-rule-created-or-modified.json) |
| GCP Audit Logs - Storage Bucket Made Public | High | every hour | [`gcp-audit-logs-storage-bucket-made-public.json`](gcp-audit-logs-storage-bucket-made-public.json) |
| GCP Audit Logs - VPC Flow Logs Disabled | High | every hour | [`gcp-audit-logs-vpc-flow-logs-disabled.json`](gcp-audit-logs-vpc-flow-logs-disabled.json) |
