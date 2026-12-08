# Business Email Compromise - Financial Fraud: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Account Elevated to New Role

`account-elevated-to-new-role.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Business%20Email%20Compromise%20-%20Financial%20Fraud/Analytic%20Rules/AccountElevatedtoNewRole.yaml)

- Not fixed: the query drops TimeGenerated at “| evaluate” and the converter can’t safely add it back there. The rule still works, but each alert shows the whole lookback window instead of when the event happened. To fix it, edit the query below so TimeGenerated is in the final results (in a summarize, add TimeGenerated = max(TimeGenerated)).
