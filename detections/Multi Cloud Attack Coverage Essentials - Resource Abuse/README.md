# Multi Cloud Attack Coverage Essentials - Resource Abuse

8 rules, ready for Defender. 1 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#multi-cloud-attack-coverage-essentials---resource-abuse).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Multi%20Cloud%20Attack%20Coverage%20Essentials%20-%20Resource%20Abuse/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Cross-Cloud Password Spray detection | Medium | every day | [`cross-cloud-password-spray-detection.json`](cross-cloud-password-spray-detection.json) |
| Cross-Cloud Suspicious Compute resource creation in GCP | Low | every day | [`cross-cloud-suspicious-compute-resource-creation-in-gcp.json`](cross-cloud-suspicious-compute-resource-creation-in-gcp.json) |
| Cross-Cloud Unauthorized Credential Access Detection From AWS RDS Login | Medium | every day | [`cross-cloud-unauthorized-credential-access-detection-from-aws-rd.json`](cross-cloud-unauthorized-credential-access-detection-from-aws-rd.json) |
| High-Risk Cross-Cloud User Impersonation | Medium | every day | [`high-risk-cross-cloud-user-impersonation.json`](high-risk-cross-cloud-user-impersonation.json) |
| Successful AWS Console Login from IP Address Observed Conducting Password Spray | Medium | every day | [`successful-aws-console-login-from-ip-address-observed-conducting.json`](successful-aws-console-login-from-ip-address-observed-conducting.json) |
| Suspicious AWS console logins by credential access alerts | Medium | every day | [`suspicious-aws-console-logins-by-credential-access-alerts.json`](suspicious-aws-console-logins-by-credential-access-alerts.json) |
| Unauthorized user access across AWS and Azure | Medium | every day | [`unauthorized-user-access-across-aws-and-azure.json`](unauthorized-user-access-across-aws-and-azure.json) |
| User impersonation by Identity Protection alerts | Medium | every day | [`user-impersonation-by-identity-protection-alerts.json`](user-impersonation-by-identity-protection-alerts.json) |
