# Microsoft Business Applications: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Dataverse - Terminated employee exfiltration over email

`dataverse-terminated-employee-exfiltration-over-email.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Microsoft%20Business%20Applications/Analytic%20Rules/Dataverse%20-%20Terminated%20employee%20exfiltration%20over%20email.yaml)

- The rule looks at 14 days of data. With Defender tables, a rule only gets that much history if it runs every 24 hours, so it will. Alerts can come up to 1 day later than in Sentinel.
- Defender wants ReportId in the results to link each alert to its event. The converter couldn’t add it without changing what the query finds, so add it to the last summarize or project yourself. Without it, the alert is less precise.

## Dataverse - Terminated employee exfiltration to USB drive

`dataverse-terminated-employee-exfiltration-to-usb-drive.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Microsoft%20Business%20Applications/Analytic%20Rules/Dataverse%20-%20Terminated%20employee%20exfiltration%20to%20USB%20drive.yaml)

- The rule looks at 14 days of data. With Defender tables, a rule only gets that much history if it runs every 24 hours, so it will. Alerts can come up to 1 day later than in Sentinel.
- Defender wants ReportId in the results to link each alert to its event and device. The converter couldn’t add it without changing what the query finds, so add it to the last summarize or project yourself. Without it, the alert is less precise.

## Power Apps - Multiple users access a malicious link after launching new app

`power-apps-multiple-users-access-a-malicious-link-after-launchin.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Microsoft%20Business%20Applications/Analytic%20Rules/Power%20Apps%20-%20Multiple%20users%20access%20a%20malicious%20link%20after%20launching%20new%20app.yaml)

- The rule looks at 14 days of data. With Defender tables, a rule only gets that much history if it runs every 24 hours, so it will. Alerts can come up to 1 day later than in Sentinel.
- Defender wants ReportId in the results to link each alert to its event. The converter couldn’t add it without changing what the query finds, so add it to the last summarize or project yourself. Without it, the alert is less precise.
