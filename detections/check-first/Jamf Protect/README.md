# Jamf Protect: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Jamf Protect - Alerts

`jamf-protect-alerts.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Jamf%20Protect/Analytic%20Rules/JamfProtectAlerts.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because jamfprotectalerts_CL can’t run continuously, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.

## Jamf Protect - Network Threats

`jamf-protect-network-threats.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Jamf%20Protect/Analytic%20Rules/JamfProtectNetworkThreats.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because it reads no table we recognise, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.

## Jamf Protect - Unified Logs

`jamf-protect-unified-logs.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Jamf%20Protect/Analytic%20Rules/JamfProtectUnifiedLogs.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because it reads no table we recognise, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.
