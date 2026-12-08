# Semperis Directory Services Protector: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Semperis DSP Operations Critical Notifications

`semperis-dsp-operations-critical-notifications.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Semperis%20Directory%20Services%20Protector/Analytic%20Rules/Semperis_DSP_Operations_Critical_Notifications_.yaml)

- Not fixed: the query drops TimeGenerated at “| evaluate” and the converter can’t safely add it back there. The rule still works, but each alert shows the whole lookback window instead of when the event happened. To fix it, edit the query below so TimeGenerated is in the final results (in a summarize, add TimeGenerated = max(TimeGenerated)).

## Semperis DSP RBAC Changes

`semperis-dsp-rbac-changes.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Semperis%20Directory%20Services%20Protector/Analytic%20Rules/Semperis_DSP_RBAC_Changes.yaml)

- Not fixed: the query drops TimeGenerated at “| evaluate” and the converter can’t safely add it back there. The rule still works, but each alert shows the whole lookback window instead of when the event happened. To fix it, edit the query below so TimeGenerated is in the final results (in a summarize, add TimeGenerated = max(TimeGenerated)).
