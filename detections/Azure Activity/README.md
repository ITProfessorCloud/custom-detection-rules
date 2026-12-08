# Azure Activity

14 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Azure%20Activity/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Azure Machine Learning Write Operations | Low | every day | [`azure-machine-learning-write-operations.json`](azure-machine-learning-write-operations.json) |
| Creation of expensive computes in Azure | Low | every day | [`creation-of-expensive-computes-in-azure.json`](creation-of-expensive-computes-in-azure.json) |
| Mass Cloud resource deletions Time Series Anomaly | Medium | every day | [`mass-cloud-resource-deletions-time-series-anomaly.json`](mass-cloud-resource-deletions-time-series-anomaly.json) |
| Microsoft Entra ID Hybrid Health AD FS New Server | Medium | every day | [`microsoft-entra-id-hybrid-health-ad-fs-new-server.json`](microsoft-entra-id-hybrid-health-ad-fs-new-server.json) |
| Microsoft Entra ID Hybrid Health AD FS Service Delete | Medium | every day | [`microsoft-entra-id-hybrid-health-ad-fs-service-delete.json`](microsoft-entra-id-hybrid-health-ad-fs-service-delete.json) |
| Microsoft Entra ID Hybrid Health AD FS Suspicious Application | Medium | every day | [`microsoft-entra-id-hybrid-health-ad-fs-suspicious-application.json`](microsoft-entra-id-hybrid-health-ad-fs-suspicious-application.json) |
| New CloudShell User | Low | every day | [`new-cloudshell-user.json`](new-cloudshell-user.json) |
| NRT Creation of expensive computes in Azure | Medium | every 5 minutes | [`nrt-creation-of-expensive-computes-in-azure.json`](nrt-creation-of-expensive-computes-in-azure.json) |
| NRT Microsoft Entra ID Hybrid Health AD FS New Server | Medium | every hour | [`nrt-microsoft-entra-id-hybrid-health-ad-fs-new-server.json`](nrt-microsoft-entra-id-hybrid-health-ad-fs-new-server.json) |
| Rare subscription-level operations in Azure | Low | every day | [`rare-subscription-level-operations-in-azure.json`](rare-subscription-level-operations-in-azure.json) |
| Subscription moved to another tenant | Low | every 5 minutes | [`subscription-moved-to-another-tenant.json`](subscription-moved-to-another-tenant.json) |
| Suspicious granting of permissions to an account | Medium | every day | [`suspicious-granting-of-permissions-to-an-account.json`](suspicious-granting-of-permissions-to-an-account.json) |
| Suspicious number of resource creation or deployment activities | Medium | every day | [`suspicious-number-of-resource-creation-or-deployment-activities.json`](suspicious-number-of-resource-creation-or-deployment-activities.json) |
| Suspicious Resource deployment | Low | every day | [`suspicious-resource-deployment.json`](suspicious-resource-deployment.json) |

## Good to know

- **NRT Creation of expensive computes in Azure**: It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
