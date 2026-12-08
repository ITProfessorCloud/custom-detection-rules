# iboss: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## iboss - Command-and-Control Detected

`iboss-command-and-control-detected.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/iboss/Analytic%20Rules/ibossCommandAndControlDetected.yaml)

- The final results drop TimeGenerated. The converter added “| extend TimeGenerated = todatetime(EventTime)” at the end, because EventTime is the only time column left. Check that’s the time you want each alert to show; if not, change it in the query below.

## iboss - Malware Detected

`iboss-malware-detected.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/iboss/Analytic%20Rules/ibossMalwareDetected.yaml)

- The final results drop TimeGenerated. The converter added “| extend TimeGenerated = todatetime(EventTime)” at the end, because EventTime is the only time column left. Check that’s the time you want each alert to show; if not, change it in the query below.
