# NetskopeWebTx

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/NetskopeWebTx/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Netskope - Anomalous User Behavior (High Volume from Unmanaged Device) | Medium | every hour | [`netskope-anomalous-user-behavior-high-volume-from-unmanaged-devi.json`](netskope-anomalous-user-behavior-high-volume-from-unmanaged-devi.json) |
| Netskope - Data Movement Tracking (Upload/Download Monitoring) | Informational | every hour | [`netskope-data-movement-tracking-upload-download-monitoring.json`](netskope-data-movement-tracking-upload-download-monitoring.json) |
| Netskope - Excessive Downloads Detection (Spike vs Baseline) | Medium | every hour | [`netskope-excessive-downloads-detection-spike-vs-baseline.json`](netskope-excessive-downloads-detection-spike-vs-baseline.json) |
| Netskope - Heavy Personal Cloud Storage Usage (Shadow IT) | Medium | every hour | [`netskope-heavy-personal-cloud-storage-usage-shadow-it.json`](netskope-heavy-personal-cloud-storage-usage-shadow-it.json) |
| Netskope - Impossible Travel Detection (Two Countries in Less Than 1 Hour) | High | every hour | [`netskope-impossible-travel-detection-two-countries-in-less-than.json`](netskope-impossible-travel-detection-two-countries-in-less-than.json) |
| Netskope - Large Outbound Data Transfer / Sensitive Upload (DLP) | High | every hour | [`netskope-large-outbound-data-transfer-sensitive-upload-dlp.json`](netskope-large-outbound-data-transfer-sensitive-upload-dlp.json) |
| Netskope - New Risky App Access vs 7-Day Baseline | Medium | every day | [`netskope-new-risky-app-access-vs-7-day-baseline.json`](netskope-new-risky-app-access-vs-7-day-baseline.json) |
| Netskope - Repeated or Critical Policy Violations | High | every hour | [`netskope-repeated-or-critical-policy-violations.json`](netskope-repeated-or-critical-policy-violations.json) |
| Netskope - Suspicious Network Context (Unusual IPs/Geo/Ports) | Medium | every hour | [`netskope-suspicious-network-context-unusual-ips-geo-ports.json`](netskope-suspicious-network-context-unusual-ips-geo-ports.json) |
| Netskope - Unsanctioned/Risky Cloud App Access (Shadow IT) | Medium | every hour | [`netskope-unsanctioned-risky-cloud-app-access-shadow-it.json`](netskope-unsanctioned-risky-cloud-app-access-shadow-it.json) |
