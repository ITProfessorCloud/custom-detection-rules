# Dev 0270 Detection and Hunting: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Dev-0270 Malicious Powershell usage

`dev-0270-malicious-powershell-usage.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Dev%200270%20Detection%20and%20Hunting/Analytic%20Rules/Dev-0270PowershellSep2022.yaml)

- Defender wants ReportId and DeviceId in the results to link each alert to its event and device. The converter couldn’t add them without changing what the query finds, so add them to the last summarize or project yourself. Without them, the alert is less precise.

## DEV-0270 New User Creation

`dev-0270-new-user-creation.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Dev%200270%20Detection%20and%20Hunting/Analytic%20Rules/Dev-0270NewUserSep2022.yaml)

- Defender wants ReportId and DeviceId in the results to link each alert to its event and device. The converter couldn’t add them without changing what the query finds, so add them to the last summarize or project yourself. Without them, the alert is less precise.

## Dev-0270 Registry IOC - September 2022

`dev-0270-registry-ioc-september-2022.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Dev%200270%20Detection%20and%20Hunting/Analytic%20Rules/Dev-0270RegistryIOCSep2022.yaml)

- Defender wants ReportId and DeviceId in the results to link each alert to its event and device. The converter couldn’t add them without changing what the query finds, so add them to the last summarize or project yourself. Without them, the alert is less precise.

## Dev-0270 WMIC  Discovery

`dev-0270-wmic-discovery.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Dev%200270%20Detection%20and%20Hunting/Analytic%20Rules/Dev-0270WMICDiscoverySep2022.yaml)

- Defender wants ReportId and DeviceId in the results to link each alert to its event and device. The converter couldn’t add them without changing what the query finds, so add them to the last summarize or project yourself. Without them, the alert is less precise.
