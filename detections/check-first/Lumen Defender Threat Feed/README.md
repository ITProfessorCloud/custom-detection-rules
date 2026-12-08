# Lumen Defender Threat Feed: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Lumen TI IPAddress in DeviceEvents

`lumen-ti-ipaddress-in-deviceevents.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Lumen%20Defender%20Threat%20Feed/Analytic%20Rules/Lumen_IPEntity_DeviceEvents.yaml)

- The rule looks at 14 days of data. With Defender tables, a rule only gets that much history if it runs every 24 hours, so it will. Alerts can come up to 1 day later than in Sentinel.
- Defender wants DeviceId in the results to link each alert to its event and device. The converter couldn’t add it without changing what the query finds, so add it to the last summarize or project yourself. Without it, the alert is less precise.
