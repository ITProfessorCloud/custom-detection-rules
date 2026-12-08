# MicrosoftPurviewInsiderRiskManagement: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Insider Risk_Risky User Access By Application

`insider-risk-risky-user-access-by-application.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/MicrosoftPurviewInsiderRiskManagement/Analytic%20Rules/InsiderRiskyAccessByApplication.yaml)

- Not fixed: the query drops TimeGenerated at “| evaluate” and the converter can’t safely add it back there. The rule still works, but each alert shows the whole lookback window instead of when the event happened. To fix it, edit the query below so TimeGenerated is in the final results (in a summarize, add TimeGenerated = max(TimeGenerated)).
