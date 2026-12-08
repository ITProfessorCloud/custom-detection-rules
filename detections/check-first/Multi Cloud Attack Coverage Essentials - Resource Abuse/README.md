# Multi Cloud Attack Coverage Essentials - Resource Abuse: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Cross-Cloud Suspicious user activity observed in GCP Envourment

`cross-cloud-suspicious-user-activity-observed-in-gcp-envourment.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Multi%20Cloud%20Attack%20Coverage%20Essentials%20-%20Resource%20Abuse/Analytic%20Rules/CrossCloudSuspiciousUserActivityObservedInGCPEnvourment.yaml)

- The rule uses GCPAuditLogs (custom details), GCPUserUPN (the alert title or description), but the query’s final results don’t have those columns. The test script will fail it, and Defender can’t fill them in. Add them to the last project or summarize, or change the mapping.
