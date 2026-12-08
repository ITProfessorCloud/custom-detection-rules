# AzureDevOpsAuditing

19 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/AzureDevOpsAuditing/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Azure DevOps Administrator Group Monitoring | Medium | every 3 hours | [`azure-devops-administrator-group-monitoring.json`](azure-devops-administrator-group-monitoring.json) |
| Azure DevOps Agent Pool Created Then Deleted | High | every day | [`azure-devops-agent-pool-created-then-deleted.json`](azure-devops-agent-pool-created-then-deleted.json) |
| Azure DevOps Audit Detection for known malicious tooling | High | every day | [`azure-devops-audit-detection-for-known-malicious-tooling.json`](azure-devops-audit-detection-for-known-malicious-tooling.json) |
| Azure DevOps Audit Stream Disabled | High | every day | [`azure-devops-audit-stream-disabled.json`](azure-devops-audit-stream-disabled.json) |
| Azure DevOps Build Variable Modified by New User | Medium | every day | [`azure-devops-build-variable-modified-by-new-user.json`](azure-devops-build-variable-modified-by-new-user.json) |
| Azure DevOps New Extension Added | Low | every day | [`azure-devops-new-extension-added.json`](azure-devops-new-extension-added.json) |
| Azure DevOps PAT used with Browser | Medium | every day | [`azure-devops-pat-used-with-browser.json`](azure-devops-pat-used-with-browser.json) |
| Azure DevOps Personal Access Token (PAT) misuse | High | every hour | [`azure-devops-personal-access-token-pat-misuse.json`](azure-devops-personal-access-token-pat-misuse.json) |
| Azure DevOps Pipeline Created and Deleted on the Same Day | Medium | every day | [`azure-devops-pipeline-created-and-deleted-on-the-same-day.json`](azure-devops-pipeline-created-and-deleted-on-the-same-day.json) |
| Azure DevOps Pipeline modified by a new user | Medium | every day | [`azure-devops-pipeline-modified-by-a-new-user.json`](azure-devops-pipeline-modified-by-a-new-user.json) |
| Azure DevOps Pull Request Policy Bypassing - Historic allow list | Medium | every 3 hours | [`azure-devops-pull-request-policy-bypassing-historic-allow-list.json`](azure-devops-pull-request-policy-bypassing-historic-allow-list.json) |
| Azure DevOps Retention Reduced | Low | every day | [`azure-devops-retention-reduced.json`](azure-devops-retention-reduced.json) |
| Azure DevOps Service Connection Abuse | Medium | every day | [`azure-devops-service-connection-abuse.json`](azure-devops-service-connection-abuse.json) |
| Azure DevOps Service Connection Addition/Abuse - Historic allow list | Medium | every 6 hours | [`azure-devops-service-connection-addition-abuse-historic-allow-li.json`](azure-devops-service-connection-addition-abuse-historic-allow-li.json) |
| Azure DevOps Variable Secret Not Secured | Medium | every day | [`azure-devops-variable-secret-not-secured.json`](azure-devops-variable-secret-not-secured.json) |
| External Upstream Source Added to Azure DevOps Feed | Medium | every day | [`external-upstream-source-added-to-azure-devops-feed.json`](external-upstream-source-added-to-azure-devops-feed.json) |
| New Agent Added to Pool by New User or Added to a New OS Type | Medium | every day | [`new-agent-added-to-pool-by-new-user-or-added-to-a-new-os-type.json`](new-agent-added-to-pool-by-new-user-or-added-to-a-new-os-type.json) |
| New PA, PCA, or PCAS added to Azure DevOps | Medium | every day | [`new-pa-pca-or-pcas-added-to-azure-devops.json`](new-pa-pca-or-pcas-added-to-azure-devops.json) |
| NRT Azure DevOps Audit Stream Disabled | High | every 5 minutes | [`nrt-azure-devops-audit-stream-disabled.json`](nrt-azure-devops-audit-stream-disabled.json) |

## Good to know

- **NRT Azure DevOps Audit Stream Disabled**: It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
