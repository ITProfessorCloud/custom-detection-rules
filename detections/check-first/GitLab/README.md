# GitLab: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## GitLab - Brute-force Attempts

`gitlab-brute-force-attempts.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/GitLab/Analytic%20Rules/GitLab_BruteForce.yaml)

- The final results drop TimeGenerated. The converter added “| extend TimeGenerated = todatetime(EventTime)” at the end, because EventTime is the only time column left. Check that’s the time you want each alert to show; if not, change it in the query below.
