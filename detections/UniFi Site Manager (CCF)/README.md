# UniFi Site Manager (CCF)

22 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/UniFi%20Site%20Manager%20(CCF)/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| UniFi Site Manager: Console firmware likely security-relevant | High | every 3 hours | [`unifi-site-manager-console-firmware-likely-security-relevant.json`](unifi-site-manager-console-firmware-likely-security-relevant.json) |
| UniFi Site Manager: Controller Connection State Change | Medium | every 15 minutes | [`unifi-site-manager-controller-connection-state-change.json`](unifi-site-manager-controller-connection-state-change.json) |
| UniFi Site Manager: Data Connector Health | Medium | every 15 minutes | [`unifi-site-manager-data-connector-health.json`](unifi-site-manager-data-connector-health.json) |
| UniFi Site Manager: Device Offline | Medium | every 15 minutes | [`unifi-site-manager-device-offline.json`](unifi-site-manager-device-offline.json) |
| UniFi Site Manager: External WAN IP changed | High | every hour | [`unifi-site-manager-external-wan-ip-changed.json`](unifi-site-manager-external-wan-ip-changed.json) |
| UniFi Site Manager: Firmware Update Available | Low | every day | [`unifi-site-manager-firmware-update-available.json`](unifi-site-manager-firmware-update-available.json) |
| UniFi Site Manager: IPS signature count dropped >50% | Medium | every 6 hours | [`unifi-site-manager-ips-signature-count-dropped-50.json`](unifi-site-manager-ips-signature-count-dropped-50.json) |
| UniFi Site Manager: IPS/IDS disabled or misconfigured | High | every 15 minutes | [`unifi-site-manager-ips-ids-disabled-or-misconfigured.json`](unifi-site-manager-ips-ids-disabled-or-misconfigured.json) |
| UniFi Site Manager: ISP Downtime | High | every 15 minutes | [`unifi-site-manager-isp-downtime.json`](unifi-site-manager-isp-downtime.json) |
| UniFi Site Manager: ISP High Latency | Medium | every 15 minutes | [`unifi-site-manager-isp-high-latency.json`](unifi-site-manager-isp-high-latency.json) |
| UniFi Site Manager: ISP Packet Loss | Medium | every 15 minutes | [`unifi-site-manager-isp-packet-loss.json`](unifi-site-manager-isp-packet-loss.json) |
| UniFi Site Manager: ISP SLA Breach | Medium | every hour | [`unifi-site-manager-isp-sla-breach.json`](unifi-site-manager-isp-sla-breach.json) |
| UniFi Site Manager: Multiple Devices Offline | High | every 15 minutes | [`unifi-site-manager-multiple-devices-offline.json`](unifi-site-manager-multiple-devices-offline.json) |
| UniFi Site Manager: New critical notifications appeared | Medium | every 15 minutes | [`unifi-site-manager-new-critical-notifications-appeared.json`](unifi-site-manager-new-critical-notifications-appeared.json) |
| UniFi Site Manager: New Device Adopted | Informational | every hour | [`unifi-site-manager-new-device-adopted.json`](unifi-site-manager-new-device-adopted.json) |
| UniFi Site Manager: New WAN issue index recorded | Medium | every 15 minutes | [`unifi-site-manager-new-wan-issue-index-recorded.json`](unifi-site-manager-new-wan-issue-index-recorded.json) |
| UniFi Site Manager: New WAN2 (secondary) issue recorded | Medium | every 15 minutes | [`unifi-site-manager-new-wan2-secondary-issue-recorded.json`](unifi-site-manager-new-wan2-secondary-issue-recorded.json) |
| UniFi Site Manager: Pending firmware updates outstanding for 7d+ | Low | every day | [`unifi-site-manager-pending-firmware-updates-outstanding-for-7d.json`](unifi-site-manager-pending-firmware-updates-outstanding-for-7d.json) |
| UniFi Site Manager: Site Health Critical | High | every 15 minutes | [`unifi-site-manager-site-health-critical.json`](unifi-site-manager-site-health-critical.json) |
| UniFi Site Manager: System log shipping disabled | High | every 15 minutes | [`unifi-site-manager-system-log-shipping-disabled.json`](unifi-site-manager-system-log-shipping-disabled.json) |
| UniFi Site Manager: WAN uptime below 99% | Medium | every hour | [`unifi-site-manager-wan-uptime-below-99.json`](unifi-site-manager-wan-uptime-below-99.json) |
| UniFi Site Manager: WiFi quality degraded (high TX retry) | Low | every hour | [`unifi-site-manager-wifi-quality-degraded-high-tx-retry.json`](unifi-site-manager-wifi-quality-degraded-high-tx-retry.json) |
