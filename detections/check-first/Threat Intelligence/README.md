# Threat Intelligence: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Preview - TI map Domain entity to Cloud App Events

`preview-ti-map-domain-entity-to-cloud-app-events.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Threat%20Intelligence/Analytic%20Rules/DomainEntity_CloudAppEvents.yaml)

- The rule looks at 14 days of data. With Defender tables, a rule only gets that much history if it runs every 24 hours, so it will. Alerts can come up to 1 day later than in Sentinel.
- Defender wants ReportId in the results to link each alert to its event. The converter couldn’t add it without changing what the query finds, so add it to the last summarize or project yourself. Without it, the alert is less precise.

## Preview - TI map Email entity to Cloud App Events

`preview-ti-map-email-entity-to-cloud-app-events.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Threat%20Intelligence/Analytic%20Rules/EmailEntity_CloudAppEvents.yaml)

- The rule looks at 14 days of data. With Defender tables, a rule only gets that much history if it runs every 24 hours, so it will. Alerts can come up to 1 day later than in Sentinel.
- Defender wants ReportId in the results to link each alert to its event. The converter couldn’t add it without changing what the query finds, so add it to the last summarize or project yourself. Without it, the alert is less precise.

## Preview - TI map IP entity to Cloud App Events

`preview-ti-map-ip-entity-to-cloud-app-events.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Threat%20Intelligence/Analytic%20Rules/IPEntity_CloudAppEvents.yaml)

- The rule looks at 14 days of data. With Defender tables, a rule only gets that much history if it runs every 24 hours, so it will. Alerts can come up to 1 day later than in Sentinel.
- The final results drop TimeGenerated. The converter added “| extend TimeGenerated = todatetime(ExpirationDateTime)” at the end, because ExpirationDateTime is the only time column left. Check that’s the time you want each alert to show; if not, change it in the query below.
- Defender wants ReportId in the results to link each alert to its event. The converter couldn’t add it without changing what the query finds, so add it to the last summarize or project yourself. Without it, the alert is less precise.

## Preview - TI map URL entity to Cloud App Events

`preview-ti-map-url-entity-to-cloud-app-events.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Threat%20Intelligence/Analytic%20Rules/URLEntity_CloudAppEvents.yaml)

- The rule looks at 14 days of data. With Defender tables, a rule only gets that much history if it runs every 24 hours, so it will. Alerts can come up to 1 day later than in Sentinel.
- Defender wants ReportId in the results to link each alert to its event. The converter couldn’t add it without changing what the query finds, so add it to the last summarize or project yourself. Without it, the alert is less precise.

## TI Map Domain Entity to DeviceNetworkEvents

`ti-map-domain-entity-to-devicenetworkevents.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Threat%20Intelligence/Analytic%20Rules/DomainEntity_DeviceNetworkEvents.yaml)

- The rule looks at 14 days of data. With Defender tables, a rule only gets that much history if it runs every 24 hours, so it will. Alerts can come up to 1 day later than in Sentinel.
- Defender wants ReportId in the results to link each alert to its event and device. The converter couldn’t add it without changing what the query finds, so add it to the last summarize or project yourself. Without it, the alert is less precise.

## TI map Domain entity to EmailEvents

`ti-map-domain-entity-to-emailevents.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Threat%20Intelligence/Analytic%20Rules/DomainEntity_EmailEvents.yaml)

- The rule looks at 14 days of data. With Defender tables, a rule only gets that much history if it runs every 24 hours, so it will. Alerts can come up to 1 day later than in Sentinel.
- Defender wants ReportId in the results to link each alert to its event. The converter couldn’t add it without changing what the query finds, so add it to the last summarize or project yourself. Without it, the alert is less precise.

## TI map Domain entity to EmailUrlInfo

`ti-map-domain-entity-to-emailurlinfo.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Threat%20Intelligence/Analytic%20Rules/DomainEntity_EmailUrlInfo.yaml)

- The rule looks at 14 days of data. With Defender tables, a rule only gets that much history if it runs every 24 hours, so it will. Alerts can come up to 1 day later than in Sentinel.
- Defender wants ReportId in the results to link each alert to its event. The converter couldn’t add it without changing what the query finds, so add it to the last summarize or project yourself. Without it, the alert is less precise.

## TI map Email entity to EmailEvents

`ti-map-email-entity-to-emailevents.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Threat%20Intelligence/Analytic%20Rules/EmailEntity_EmailEvents.yaml)

- The rule looks at 14 days of data. With Defender tables, a rule only gets that much history if it runs every 24 hours, so it will. Alerts can come up to 1 day later than in Sentinel.
- Defender wants ReportId in the results to link each alert to its event. The converter couldn’t add it without changing what the query finds, so add it to the last summarize or project yourself. Without it, the alert is less precise.

## TI map File Hash to DeviceFileEvents Event

`ti-map-file-hash-to-devicefileevents-event.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Threat%20Intelligence/Analytic%20Rules/FileHashEntity_DeviceFileEvents.yaml)

- The rule looks at 14 days of data. With Defender tables, a rule only gets that much history if it runs every 24 hours, so it will. Alerts can come up to 1 day later than in Sentinel.
- Defender wants ReportId in the results to link each alert to its event and device. The converter couldn’t add it without changing what the query finds, so add it to the last summarize or project yourself. Without it, the alert is less precise.

## TI Map IP Entity to DeviceNetworkEvents

`ti-map-ip-entity-to-devicenetworkevents.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Threat%20Intelligence/Analytic%20Rules/IPEntity_DeviceNetworkEvents.yaml)

- The rule looks at 14 days of data. With Defender tables, a rule only gets that much history if it runs every 24 hours, so it will. Alerts can come up to 1 day later than in Sentinel.
- Defender wants ReportId and DeviceId in the results to link each alert to its event and device. The converter couldn’t add them without changing what the query finds, so add them to the last summarize or project yourself. Without them, the alert is less precise.
- The rule uses RemoteUrl (who the alert is about), but the query’s final results don’t have that column. The test script will fail it, and Defender can’t fill it in. Add it to the last project or summarize, or change the mapping.

## TI Map URL Entity to DeviceNetworkEvents

`ti-map-url-entity-to-devicenetworkevents.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Threat%20Intelligence/Analytic%20Rules/URLEntity_DeviceNetworkEvents.yaml)

- The rule looks at 14 days of data. With Defender tables, a rule only gets that much history if it runs every 24 hours, so it will. Alerts can come up to 1 day later than in Sentinel.
- Defender wants ReportId in the results to link each alert to its event and device. The converter couldn’t add it without changing what the query finds, so add it to the last summarize or project yourself. Without it, the alert is less precise.

## TI Map URL Entity to EmailUrlInfo

`ti-map-url-entity-to-emailurlinfo.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Threat%20Intelligence/Analytic%20Rules/URLEntity_EmailUrlInfo.yaml)

- The rule looks at 14 days of data. With Defender tables, a rule only gets that much history if it runs every 24 hours, so it will. Alerts can come up to 1 day later than in Sentinel.
- Defender wants ReportId in the results to link each alert to its event. The converter couldn’t add it without changing what the query finds, so add it to the last summarize or project yourself. Without it, the alert is less precise.

## TI Map URL Entity to UrlClickEvents

`ti-map-url-entity-to-urlclickevents.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Threat%20Intelligence/Analytic%20Rules/URLEntity_UrlClickEvents.yaml)

- The rule looks at 14 days of data. With Defender tables, a rule only gets that much history if it runs every 24 hours, so it will. Alerts can come up to 1 day later than in Sentinel.
