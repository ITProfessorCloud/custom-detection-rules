# VMware SD-WAN and SASE

13 rules, ready for Defender. 1 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#vmware-sd-wan-and-sase).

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
| VMware Cloud Web Security - Policy Change Detected | Informational | every hour | [`vmware-cloud-web-security-policy-change-detected.json`](vmware-cloud-web-security-policy-change-detected.json) |
| VMware Cloud Web Security - Policy Publish Event | Informational | every hour | [`vmware-cloud-web-security-policy-publish-event.json`](vmware-cloud-web-security-policy-publish-event.json) |
| VMware Cloud Web Security - Web Access Policy Violation | Medium | every hour | [`vmware-cloud-web-security-web-access-policy-violation.json`](vmware-cloud-web-security-web-access-policy-violation.json) |
| VMware SD-WAN - Orchestrator Audit Event | Informational | every hour | [`vmware-sd-wan-orchestrator-audit-event.json`](vmware-sd-wan-orchestrator-audit-event.json) |
| VMware SD-WAN Edge - All Cloud Security Service Tunnels DOWN | Medium | every hour | [`vmware-sd-wan-edge-all-cloud-security-service-tunnels-down.json`](vmware-sd-wan-edge-all-cloud-security-service-tunnels-down.json) |
| VMware SD-WAN Edge - Device Congestion Alert - Packet Drops | Medium | every hour | [`vmware-sd-wan-edge-device-congestion-alert-packet-drops.json`](vmware-sd-wan-edge-device-congestion-alert-packet-drops.json) |
| VMware SD-WAN Edge - IDS/IPS Alert triggered (Search API) | High | every hour | [`vmware-sd-wan-edge-ids-ips-alert-triggered-search-api.json`](vmware-sd-wan-edge-ids-ips-alert-triggered-search-api.json) |
| VMware SD-WAN Edge - IDS/IPS Alert triggered (Syslog) | High | every hour | [`vmware-sd-wan-edge-ids-ips-alert-triggered-syslog.json`](vmware-sd-wan-edge-ids-ips-alert-triggered-syslog.json) |
| VMware SD-WAN Edge - IDS/IPS Signature Update Failed | High | every hour | [`vmware-sd-wan-edge-ids-ips-signature-update-failed.json`](vmware-sd-wan-edge-ids-ips-signature-update-failed.json) |
| VMware SD-WAN Edge - IDS/IPS Signature Update Succeeded | Informational | every hour | [`vmware-sd-wan-edge-ids-ips-signature-update-succeeded.json`](vmware-sd-wan-edge-ids-ips-signature-update-succeeded.json) |
| VMware SD-WAN Edge - Network Anomaly Detection - Potential Fragmentation Attack | Low | every hour | [`vmware-sd-wan-edge-network-anomaly-detection-potential-fragmenta.json`](vmware-sd-wan-edge-network-anomaly-detection-potential-fragmenta.json) |
| VMware SD-WAN Edge - Network Anomaly Detection - RPF Check Failure | Low | every hour | [`vmware-sd-wan-edge-network-anomaly-detection-rpf-check-failure.json`](vmware-sd-wan-edge-network-anomaly-detection-rpf-check-failure.json) |

## Good to know

- **VMware Cloud Web Security - Policy Change Detected**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **VMware Cloud Web Security - Policy Publish Event**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **VMware SD-WAN - Orchestrator Audit Event**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **VMware SD-WAN Edge - All Cloud Security Service Tunnels DOWN**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **VMware SD-WAN Edge - Device Congestion Alert - Packet Drops**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **VMware SD-WAN Edge - IDS/IPS Signature Update Failed**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **VMware SD-WAN Edge - IDS/IPS Signature Update Succeeded**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
