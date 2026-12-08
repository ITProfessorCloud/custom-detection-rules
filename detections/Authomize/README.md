# Authomize

21 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Authomize/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Access to AWS without MFA | Medium | every 30 minutes | [`access-to-aws-without-mfa.json`](access-to-aws-without-mfa.json) |
| Admin password not updated in 30 days | Medium | every 30 minutes | [`admin-password-not-updated-in-30-days.json`](admin-password-not-updated-in-30-days.json) |
| Admin SaaS account detected | Low | every 30 minutes | [`admin-saas-account-detected.json`](admin-saas-account-detected.json) |
| AWS role with admin privileges | High | every 30 minutes | [`aws-role-with-admin-privileges.json`](aws-role-with-admin-privileges.json) |
| AWS role with shadow admin privileges | High | every 30 minutes | [`aws-role-with-shadow-admin-privileges.json`](aws-role-with-shadow-admin-privileges.json) |
| Detect AWS IAM Users | High | every 30 minutes | [`detect-aws-iam-users.json`](detect-aws-iam-users.json) |
| Empty group with entitlements | Informational | every 30 minutes | [`empty-group-with-entitlements.json`](empty-group-with-entitlements.json) |
| IaaS admin detected | Medium | every 30 minutes | [`iaas-admin-detected.json`](iaas-admin-detected.json) |
| IaaS policy not attached to any identity | Informational | every 30 minutes | [`iaas-policy-not-attached-to-any-identity.json`](iaas-policy-not-attached-to-any-identity.json) |
| IaaS shadow admin detected | High | every 30 minutes | [`iaas-shadow-admin-detected.json`](iaas-shadow-admin-detected.json) |
| Lateral Movement Risk - Role Chain Length | Informational | every 30 minutes | [`lateral-movement-risk-role-chain-length.json`](lateral-movement-risk-role-chain-length.json) |
| New direct access policy was granted against organizational policy | Low | every 30 minutes | [`new-direct-access-policy-was-granted-against-organizational-poli.json`](new-direct-access-policy-was-granted-against-organizational-poli.json) |
| New service account gained access to IaaS resource | Informational | every 30 minutes | [`new-service-account-gained-access-to-iaas-resource.json`](new-service-account-gained-access-to-iaas-resource.json) |
| Password Exfiltration over SCIM application | High | every 30 minutes | [`password-exfiltration-over-scim-application.json`](password-exfiltration-over-scim-application.json) |
| Privileged Machines Exposed to the Internet | High | every 30 minutes | [`privileged-machines-exposed-to-the-internet.json`](privileged-machines-exposed-to-the-internet.json) |
| Refactor AWS policy based on activities in the last 60 days | High | every 30 minutes | [`refactor-aws-policy-based-on-activities-in-the-last-60-days.json`](refactor-aws-policy-based-on-activities-in-the-last-60-days.json) |
| Stale AWS policy attachment to identity | Low | every 30 minutes | [`stale-aws-policy-attachment-to-identity.json`](stale-aws-policy-attachment-to-identity.json) |
| Stale IAAS policy attachment to role | Informational | every 30 minutes | [`stale-iaas-policy-attachment-to-role.json`](stale-iaas-policy-attachment-to-role.json) |
| Unused IaaS Policy | High | every 30 minutes | [`unused-iaas-policy.json`](unused-iaas-policy.json) |
| User assigned to a default admin role | High | every 30 minutes | [`user-assigned-to-a-default-admin-role.json`](user-assigned-to-a-default-admin-role.json) |
| User without MFA | Medium | every 30 minutes | [`user-without-mfa.json`](user-without-mfa.json) |
