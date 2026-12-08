# Zinc Open Source: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Zinc Actor IOCs files - October 2022

`zinc-actor-iocs-files-october-2022.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Zinc%20Open%20Source/Analytic%20Rules/ZincOctober2022_Filename_Commandline_IOC.yaml)

- Defender wants ReportId in the results to link each alert to its event and device. The converter couldn’t add it without changing what the query finds, so add it to the last summarize or project yourself. Without it, the alert is less precise.
