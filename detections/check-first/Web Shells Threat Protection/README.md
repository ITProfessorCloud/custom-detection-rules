# Web Shells Threat Protection: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Identify SysAid Server web shell creation

`identify-sysaid-server-web-shell-creation.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Web%20Shells%20Threat%20Protection/Analytic%20Rules/PotentialMercury_Webshell.yaml)

- Defender wants ReportId and DeviceId in the results to link each alert to its event and device. The converter couldn’t add them without changing what the query finds, so add them to the last summarize or project yourself. Without them, the alert is less precise.
