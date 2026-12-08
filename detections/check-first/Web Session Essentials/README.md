# Web Session Essentials: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Detect unauthorized data transfers using timeseries anomaly (ASIM Web Session)

`detect-unauthorized-data-transfers-using-timeseries-anomaly-asim.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Web%20Session%20Essentials/Analytic%20Rules/DataExfiltrationTimeSeriesAnomaly.yaml)

- The final results drop TimeGenerated. The converter added “| extend TimeGenerated = todatetime(AnomalyHour)” at the end, because AnomalyHour is the only time column left. Check that’s the time you want each alert to show; if not, change it in the query below.
