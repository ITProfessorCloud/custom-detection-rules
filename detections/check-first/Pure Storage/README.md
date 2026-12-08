# Pure Storage: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## External Fabric Module XFM1 is unhealthy

`external-fabric-module-xfm1-is-unhealthy.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Pure%20Storage/Analytic%20Rules/FB-FabricModuleUnhealthy.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because Syslog can’t run continuously, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.

## Pure Controller Failed

`pure-controller-failed.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Pure%20Storage/Analytic%20Rules/PureControllerFailed.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because Syslog can’t run continuously, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.

## Pure Failed Login

`pure-failed-login.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Pure%20Storage/Analytic%20Rules/PureFailedLogin.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because Syslog can’t run continuously, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.
- The rule uses PureLogin (who the alert is about), PureArrayName (who the alert is about), but the query’s final results don’t have those columns. The test script will fail it, and Defender can’t fill them in. Add them to the last project or summarize, or change the mapping.
