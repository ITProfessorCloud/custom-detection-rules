# GoogleCloudPlatformIAM

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/GoogleCloudPlatformIAM/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| GCP IAM - Disable Data Access Logging | Medium | every hour | [`gcp-iam-disable-data-access-logging.json`](gcp-iam-disable-data-access-logging.json) |
| GCP IAM - Empty user agent | Medium | every hour | [`gcp-iam-empty-user-agent.json`](gcp-iam-empty-user-agent.json) |
| GCP IAM - High privileged role added to service account | High | every 15 minutes | [`gcp-iam-high-privileged-role-added-to-service-account.json`](gcp-iam-high-privileged-role-added-to-service-account.json) |
| GCP IAM - New Authentication Token for Service Account | Medium | every hour | [`gcp-iam-new-authentication-token-for-service-account.json`](gcp-iam-new-authentication-token-for-service-account.json) |
| GCP IAM - New Service Account | Low | every day | [`gcp-iam-new-service-account.json`](gcp-iam-new-service-account.json) |
| GCP IAM - New Service Account Key | Low | every day | [`gcp-iam-new-service-account-key.json`](gcp-iam-new-service-account-key.json) |
| GCP IAM - Privileges Enumeration | Low | every 12 hours | [`gcp-iam-privileges-enumeration.json`](gcp-iam-privileges-enumeration.json) |
| GCP IAM - Publicly exposed storage bucket | Medium | every hour | [`gcp-iam-publicly-exposed-storage-bucket.json`](gcp-iam-publicly-exposed-storage-bucket.json) |
| GCP IAM - Service Account Enumeration | Low | every 12 hours | [`gcp-iam-service-account-enumeration.json`](gcp-iam-service-account-enumeration.json) |
| GCP IAM - Service Account Keys Enumeration | Low | every 12 hours | [`gcp-iam-service-account-keys-enumeration.json`](gcp-iam-service-account-keys-enumeration.json) |
