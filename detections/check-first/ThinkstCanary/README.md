# ThinkstCanary: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Canary alerts to incidents

`canary-alerts-to-incidents.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/ThinkstCanary/Analytic%20Rules/SentinelIncidentsFromThinkstCanaryAlerts.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because ThinkstCanaryIncidents_CL can’t run continuously, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.
