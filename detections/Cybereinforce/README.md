# Cybereinforce

18 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Cybereinforce/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| CTE - Admin Login Detected | Informational | every 30 minutes | [`cte-admin-login-detected.json`](cte-admin-login-detected.json) |
| CTE - Blocked URL Attempted | Low | every 5 minutes | [`cte-blocked-url-attempted.json`](cte-blocked-url-attempted.json) |
| CTE - Compromised Device Suspected (High-Volume IOC Blocks) | High | every 15 minutes | [`cte-compromised-device-suspected-high-volume-ioc-blocks.json`](cte-compromised-device-suspected-high-volume-ioc-blocks.json) |
| CTE - CTI Blocked URL Attempted | Medium | every 5 minutes | [`cte-cti-blocked-url-attempted.json`](cte-cti-blocked-url-attempted.json) |
| CTE - Device Enrolled but On Hold | Low | every 30 minutes | [`cte-device-enrolled-but-on-hold.json`](cte-device-enrolled-but-on-hold.json) |
| CTE - Device License Capacity Critical (99%) | High | every day | [`cte-device-license-capacity-critical-99.json`](cte-device-license-capacity-critical-99.json) |
| CTE - Device License Capacity High (95%) | Medium | every day | [`cte-device-license-capacity-high-95.json`](cte-device-license-capacity-high-95.json) |
| CTE - Device Repeatedly Blocked Across Multiple Days | Medium | every 12 hours | [`cte-device-repeatedly-blocked-across-multiple-days.json`](cte-device-repeatedly-blocked-across-multiple-days.json) |
| CTE - Enrollment Token Generated | Informational | every hour | [`cte-enrollment-token-generated.json`](cte-enrollment-token-generated.json) |
| CTE - License Expiring Critically (7 Days) | High | every day | [`cte-license-expiring-critically-7-days.json`](cte-license-expiring-critically-7-days.json) |
| CTE - License Expiring Soon (30 Days) | Medium | every day | [`cte-license-expiring-soon-30-days.json`](cte-license-expiring-soon-30-days.json) |
| CTE - Possible Company-Wide C2 Campaign (Multiple Devices, Same Destination) | High | every 30 minutes | [`cte-possible-company-wide-c2-campaign-multiple-devices-same-dest.json`](cte-possible-company-wide-c2-campaign-multiple-devices-same-dest.json) |
| CTE - Risky Device (Multiple IOC URL Hits) | Medium | every hour | [`cte-risky-device-multiple-ioc-url-hits.json`](cte-risky-device-multiple-ioc-url-hits.json) |
| CTE - Rule Capacity Critical (95%) | High | every day | [`cte-rule-capacity-critical-95.json`](cte-rule-capacity-critical-95.json) |
| CTE - Rule Capacity High (90%) | Medium | every day | [`cte-rule-capacity-high-90.json`](cte-rule-capacity-high-90.json) |
| CTE - Security Rule Changed (Created/Updated/Deleted) | Medium | every 30 minutes | [`cte-security-rule-changed-created-updated-deleted.json`](cte-security-rule-changed-created-updated-deleted.json) |
| CTE - Stale Device (No Heartbeat in 30 Days) | Medium | every day | [`cte-stale-device-no-heartbeat-in-30-days.json`](cte-stale-device-no-heartbeat-in-30-days.json) |
| CTE - Sudden Block Spike Detected | High | every 10 minutes | [`cte-sudden-block-spike-detected.json`](cte-sudden-block-spike-detected.json) |
