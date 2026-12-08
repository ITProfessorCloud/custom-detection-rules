# Blacklens: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## blacklens Insights

`blacklens-insights.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Blacklens/Analytic%20Rules/blacklensInsights.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because blacklens_CL can’t run continuously, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.
