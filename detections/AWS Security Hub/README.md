# AWS Security Hub

8 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/AWS%20Security%20Hub/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| AWS Security Hub - Detect CloudTrail trails lacking KMS encryption | Medium | every hour | [`aws-security-hub-detect-cloudtrail-trails-lacking-kms-encryption.json`](aws-security-hub-detect-cloudtrail-trails-lacking-kms-encryption.json) |
| AWS Security Hub - Detect EC2 Security groups allowing unrestricted high-risk ports | High | every hour | [`aws-security-hub-detect-ec2-security-groups-allowing-unrestricte.json`](aws-security-hub-detect-ec2-security-groups-allowing-unrestricte.json) |
| AWS Security Hub - Detect IAM Policies allowing full administrative privileges | High | every hour | [`aws-security-hub-detect-iam-policies-allowing-full-administrativ.json`](aws-security-hub-detect-iam-policies-allowing-full-administrativ.json) |
| AWS Security Hub - Detect IAM root user Access Key existence | High | every hour | [`aws-security-hub-detect-iam-root-user-access-key-existence.json`](aws-security-hub-detect-iam-root-user-access-key-existence.json) |
| AWS Security Hub - Detect root user lacking MFA | High | every hour | [`aws-security-hub-detect-root-user-lacking-mfa.json`](aws-security-hub-detect-root-user-lacking-mfa.json) |
| AWS Security Hub - Detect SQS Queue lacking encryption at rest | Medium | every hour | [`aws-security-hub-detect-sqs-queue-lacking-encryption-at-rest.json`](aws-security-hub-detect-sqs-queue-lacking-encryption-at-rest.json) |
| AWS Security Hub - Detect SQS Queue policy allowing public access | High | every hour | [`aws-security-hub-detect-sqs-queue-policy-allowing-public-access.json`](aws-security-hub-detect-sqs-queue-policy-allowing-public-access.json) |
| AWS Security Hub - Detect SSM documents public sharing enabled | High | every hour | [`aws-security-hub-detect-ssm-documents-public-sharing-enabled.json`](aws-security-hub-detect-ssm-documents-public-sharing-enabled.json) |
