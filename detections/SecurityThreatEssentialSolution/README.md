# SecurityThreatEssentialSolution

7 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/SecurityThreatEssentialSolution/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Possible AiTM Phishing Attempt Against Microsoft Entra ID | Medium | every hour | [`possible-aitm-phishing-attempt-against-microsoft-entra-id.json`](possible-aitm-phishing-attempt-against-microsoft-entra-id.json) |
| Threat Essentials - Mail redirect via ExO transport rule | Medium | every day | [`threat-essentials-mail-redirect-via-exo-transport-rule.json`](threat-essentials-mail-redirect-via-exo-transport-rule.json) |
| Threat Essentials - Mass Cloud resource deletions Time Series Anomaly | Medium | every day | [`threat-essentials-mass-cloud-resource-deletions-time-series-anom.json`](threat-essentials-mass-cloud-resource-deletions-time-series-anom.json) |
| Threat Essentials - Multiple admin membership removals from newly created admin. | Medium | every hour | [`threat-essentials-multiple-admin-membership-removals-from-newly.json`](threat-essentials-multiple-admin-membership-removals-from-newly.json) |
| Threat Essentials - NRT User added to Microsoft Entra ID Privileged Groups | Medium | every hour | [`threat-essentials-nrt-user-added-to-microsoft-entra-id-privilege.json`](threat-essentials-nrt-user-added-to-microsoft-entra-id-privilege.json) |
| Threat Essentials - Time series anomaly for data size transferred to public internet | Medium | every day | [`threat-essentials-time-series-anomaly-for-data-size-transferred.json`](threat-essentials-time-series-anomaly-for-data-size-transferred.json) |
| Threat Essentials - User Assigned Privileged Role | High | every hour | [`threat-essentials-user-assigned-privileged-role.json`](threat-essentials-user-assigned-privileged-role.json) |

## Good to know

- **Threat Essentials - NRT User added to Microsoft Entra ID Privileged Groups**: It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every hour.
