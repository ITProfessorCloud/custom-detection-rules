# AzureDevOpsAuditing: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## NRT Azure DevOps Audit Stream Disabled

`nrt-azure-devops-audit-stream-disabled.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/AzureDevOpsAuditing/Analytic%20Rules/NRT_ADOAuditStreamDisabled.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because it reads no table we recognise, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.
