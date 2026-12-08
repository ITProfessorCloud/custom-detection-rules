# GravityZone: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## NRT GravityZone Incident Alerts

`nrt-gravityzone-incident-alerts.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/GravityZone/Analytic%20Rules/Incidents.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because it reads no table we recognise, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.
