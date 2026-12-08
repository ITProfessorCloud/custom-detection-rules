# IoTOTThreatMonitoringwithDefenderforIoT

15 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/IoTOTThreatMonitoringwithDefenderforIoT/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Denial of Service (Microsoft Defender for IoT) | High | every 5 minutes | [`denial-of-service-microsoft-defender-for-iot.json`](denial-of-service-microsoft-defender-for-iot.json) |
| Excessive Login Attempts (Microsoft Defender for IoT) | High | every 5 minutes | [`excessive-login-attempts-microsoft-defender-for-iot.json`](excessive-login-attempts-microsoft-defender-for-iot.json) |
| Firmware Updates (Microsoft Defender for IoT) | Medium | every hour | [`firmware-updates-microsoft-defender-for-iot.json`](firmware-updates-microsoft-defender-for-iot.json) |
| High bandwidth in the network (Microsoft Defender for IoT) | Low | every 3 hours | [`high-bandwidth-in-the-network-microsoft-defender-for-iot.json`](high-bandwidth-in-the-network-microsoft-defender-for-iot.json) |
| Illegal Function Codes for ICS traffic (Microsoft Defender for IoT) | Medium | every hour | [`illegal-function-codes-for-ics-traffic-microsoft-defender-for-io.json`](illegal-function-codes-for-ics-traffic-microsoft-defender-for-io.json) |
| Internet Access (Microsoft Defender for IoT) | High | every 5 minutes | [`internet-access-microsoft-defender-for-iot.json`](internet-access-microsoft-defender-for-iot.json) |
| Multiple scans in the network (Microsoft Defender for IoT) | High | every 5 minutes | [`multiple-scans-in-the-network-microsoft-defender-for-iot.json`](multiple-scans-in-the-network-microsoft-defender-for-iot.json) |
| No traffic on Sensor Detected (Microsoft Defender for IoT) | High | every hour | [`no-traffic-on-sensor-detected-microsoft-defender-for-iot.json`](no-traffic-on-sensor-detected-microsoft-defender-for-iot.json) |
| PLC Stop Command (Microsoft Defender for IoT) | Medium | every hour | [`plc-stop-command-microsoft-defender-for-iot.json`](plc-stop-command-microsoft-defender-for-iot.json) |
| PLC unsecure key state (Microsoft Defender for IoT) | Low | every 3 hours | [`plc-unsecure-key-state-microsoft-defender-for-iot.json`](plc-unsecure-key-state-microsoft-defender-for-iot.json) |
| Suspicious malware found in the network (Microsoft Defender for IoT) | High | every 5 minutes | [`suspicious-malware-found-in-the-network-microsoft-defender-for-i.json`](suspicious-malware-found-in-the-network-microsoft-defender-for-i.json) |
| Unauthorized device in the network (Microsoft Defender for IoT) | Medium | every hour | [`unauthorized-device-in-the-network-microsoft-defender-for-iot.json`](unauthorized-device-in-the-network-microsoft-defender-for-iot.json) |
| Unauthorized DHCP configuration in the network (Microsoft Defender for IoT) | Medium | every hour | [`unauthorized-dhcp-configuration-in-the-network-microsoft-defende.json`](unauthorized-dhcp-configuration-in-the-network-microsoft-defende.json) |
| Unauthorized PLC changes (Microsoft Defender for IoT) | Medium | every hour | [`unauthorized-plc-changes-microsoft-defender-for-iot.json`](unauthorized-plc-changes-microsoft-defender-for-iot.json) |
| Unauthorized remote access to the network (Microsoft Defender for IoT) | Medium | every hour | [`unauthorized-remote-access-to-the-network-microsoft-defender-for.json`](unauthorized-remote-access-to-the-network-microsoft-defender-for.json) |

## Good to know

- **Denial of Service (Microsoft Defender for IoT)**: The alert’s device comes from `DeviceId`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Excessive Login Attempts (Microsoft Defender for IoT)**: The alert’s device comes from `DeviceId`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Firmware Updates (Microsoft Defender for IoT)**: The alert’s device comes from `DeviceId`. Sentinel didn’t map one, so the converter picked the obvious column.
- **High bandwidth in the network (Microsoft Defender for IoT)**: The alert’s device comes from `DeviceId`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Illegal Function Codes for ICS traffic (Microsoft Defender for IoT)**: The alert’s device comes from `DeviceId`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Internet Access (Microsoft Defender for IoT)**: The alert’s device comes from `DeviceId`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Multiple scans in the network (Microsoft Defender for IoT)**: The alert’s device comes from `DeviceId`. Sentinel didn’t map one, so the converter picked the obvious column.
- **No traffic on Sensor Detected (Microsoft Defender for IoT)**: The alert’s device comes from `DeviceId`. Sentinel didn’t map one, so the converter picked the obvious column.
- **PLC Stop Command (Microsoft Defender for IoT)**: The alert’s device comes from `DeviceId`. Sentinel didn’t map one, so the converter picked the obvious column.
- **PLC unsecure key state (Microsoft Defender for IoT)**: The alert’s device comes from `DeviceId`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Suspicious malware found in the network (Microsoft Defender for IoT)**: The alert’s device comes from `DeviceId`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Unauthorized device in the network (Microsoft Defender for IoT)**: The alert’s device comes from `DeviceId`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Unauthorized DHCP configuration in the network (Microsoft Defender for IoT)**: The alert’s device comes from `DeviceId`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Unauthorized PLC changes (Microsoft Defender for IoT)**: The alert’s device comes from `DeviceId`. Sentinel didn’t map one, so the converter picked the obvious column.
- **Unauthorized remote access to the network (Microsoft Defender for IoT)**: The alert’s device comes from `DeviceId`. Sentinel didn’t map one, so the converter picked the obvious column.
