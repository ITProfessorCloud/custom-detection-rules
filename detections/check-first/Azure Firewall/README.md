# Azure Firewall: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Abnormal Deny Rate for Source IP

`abnormal-deny-rate-for-source-ip.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Azure%20Firewall/Analytic%20Rules/Azure%20Firewall%20-%20Abnormal%20Deny%20Rate%20for%20Source%20IP.yaml)

- Not fixed: the query drops TimeGenerated and the converter can’t safely add it back there. The rule still works, but each alert shows the whole lookback window instead of when the event happened. To fix it, edit the query below so TimeGenerated is in the final results (in a summarize, add TimeGenerated = max(TimeGenerated)).

## Multiple Sources Affected by the Same TI Destination

`multiple-sources-affected-by-the-same-ti-destination.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Azure%20Firewall/Analytic%20Rules/Azure%20Firewall%20-%20Multiple%20Sources%20Affected%20by%20the%20Same%20TI%20Destination.yaml)

- Not fixed: the query drops TimeGenerated and the converter can’t safely add it back there. The rule still works, but each alert shows the whole lookback window instead of when the event happened. To fix it, edit the query below so TimeGenerated is in the final results (in a summarize, add TimeGenerated = max(TimeGenerated)).

## Port Sweep

`port-sweep.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Azure%20Firewall/Analytic%20Rules/Azure%20Firewall%20-%20Port%20Sweep.yaml)

- The final results drop TimeGenerated. The converter added “| extend TimeGenerated = todatetime(BinTime)” at the end, because BinTime is the only time column left. Check that’s the time you want each alert to show; if not, change it in the query below.
