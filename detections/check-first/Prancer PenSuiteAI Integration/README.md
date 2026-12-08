# Prancer PenSuiteAI Integration: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## PAC high severity

`pac-high-severity.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Prancer%20PenSuiteAI%20Integration/Analytic%20Rules/PAC_High_Severity.yaml)

- Not fixed: the query drops TimeGenerated and the converter can’t safely add it back there. The rule still works, but each alert shows the whole lookback window instead of when the event happened. To fix it, edit the query below so TimeGenerated is in the final results (in a summarize, add TimeGenerated = max(TimeGenerated)).
- The rule uses data_data_message_s (the alert title or description), data_data_description_s (the alert title or description), but the query’s final results don’t have those columns. The test script will fail it, and Defender can’t fill them in. Add them to the last project or summarize, or change the mapping.
