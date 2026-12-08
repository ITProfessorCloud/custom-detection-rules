# SINEC Security Guard: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## SSG_Security_Incidents

`ssg-security-incidents.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/SINEC%20Security%20Guard/Analytic%20Rules/SSG_Azure_Sentinel_analytic_rule.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because SINECSecurityGuard_CL can’t run continuously, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.
