# VMware SD-WAN and SASE

6 rules, ready for Defender. 8 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#vmware-sd-wan-and-sase).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/VMware%20SD-WAN%20and%20SASE/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| VMware Cloud Web Security - Data Loss Prevention Violation | Medium | every hour | [`vmware-cloud-web-security-data-loss-prevention-violation.json`](vmware-cloud-web-security-data-loss-prevention-violation.json) |
| VMware Cloud Web Security - Web Access Policy Violation | Medium | every hour | [`vmware-cloud-web-security-web-access-policy-violation.json`](vmware-cloud-web-security-web-access-policy-violation.json) |
| VMware SD-WAN Edge - IDS/IPS Alert triggered (Search API) | High | every hour | [`vmware-sd-wan-edge-ids-ips-alert-triggered-search-api.json`](vmware-sd-wan-edge-ids-ips-alert-triggered-search-api.json) |
| VMware SD-WAN Edge - IDS/IPS Alert triggered (Syslog) | High | every hour | [`vmware-sd-wan-edge-ids-ips-alert-triggered-syslog.json`](vmware-sd-wan-edge-ids-ips-alert-triggered-syslog.json) |
| VMware SD-WAN Edge - Network Anomaly Detection - Potential Fragmentation Attack | Low | every hour | [`vmware-sd-wan-edge-network-anomaly-detection-potential-fragmenta.json`](vmware-sd-wan-edge-network-anomaly-detection-potential-fragmenta.json) |
| VMware SD-WAN Edge - Network Anomaly Detection - RPF Check Failure | Low | every hour | [`vmware-sd-wan-edge-network-anomaly-detection-rpf-check-failure.json`](vmware-sd-wan-edge-network-anomaly-detection-rpf-check-failure.json) |
