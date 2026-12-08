# GitHub: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## GitHub Activites from a New Country

`github-activites-from-a-new-country.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/GitHub/Analytic%20Rules/GitHub%20-%20Activities%20from%20Infrequent%20Country.yaml)

- Not fixed: the query drops TimeGenerated and the converter can’t safely add it back there. The rule still works, but each alert shows the whole lookback window instead of when the event happened. To fix it, edit the query below so TimeGenerated is in the final results (in a summarize, add TimeGenerated = max(TimeGenerated)).

## NRT GitHub Two Factor Auth Disable

`nrt-github-two-factor-auth-disable.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/GitHub/Analytic%20Rules/NRT%20Two%20Factor%20Authentication%20Disabled.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because it reads no table we recognise, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.
