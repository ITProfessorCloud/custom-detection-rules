# Prancer PenSuiteAI Integration

10 rules, ready for Defender. 1 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#prancer-pensuiteai-integration).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Prancer%20PenSuiteAI%20Integration/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Disks Alerts From Prancer | High | every 3 hours | [`disks-alerts-from-prancer.json`](disks-alerts-from-prancer.json) |
| Flow Logs Alerts for Prancer | High | every 3 hours | [`flow-logs-alerts-for-prancer.json`](flow-logs-alerts-for-prancer.json) |
| NetworkSecurityGroups Alert From Prancer | High | every 3 hours | [`networksecuritygroups-alert-from-prancer.json`](networksecuritygroups-alert-from-prancer.json) |
| Registries Alerts for Prancer | High | every 3 hours | [`registries-alerts-for-prancer.json`](registries-alerts-for-prancer.json) |
| Sites Alerts for Prancer | High | every 3 hours | [`sites-alerts-for-prancer.json`](sites-alerts-for-prancer.json) |
| Storage Accounts Alerts From Prancer | High | every 3 hours | [`storage-accounts-alerts-from-prancer.json`](storage-accounts-alerts-from-prancer.json) |
| Subnets Alerts for Prancer | High | every 3 hours | [`subnets-alerts-for-prancer.json`](subnets-alerts-for-prancer.json) |
| Vaults Alerts for Prancer | High | every 3 hours | [`vaults-alerts-for-prancer.json`](vaults-alerts-for-prancer.json) |
| Virtual Machines Alerts for Prancer | High | every 3 hours | [`virtual-machines-alerts-for-prancer.json`](virtual-machines-alerts-for-prancer.json) |
| VirtualNetworkPeerings Alerts From Prancer | High | every 3 hours | [`virtualnetworkpeerings-alerts-from-prancer.json`](virtualnetworkpeerings-alerts-from-prancer.json) |
