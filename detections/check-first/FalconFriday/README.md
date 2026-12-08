# FalconFriday: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Beacon Traffic Based on Common User Agents Visiting Limited Number of Domains

`beacon-traffic-based-on-common-user-agents-visiting-limited-numb.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/FalconFriday/Analytic%20Rules/RecognizingBeaconingTraffic.yaml)

- Not fixed: the query drops TimeGenerated and the converter can’t safely add it back there. The rule still works, but each alert shows the whole lookback window instead of when the event happened. To fix it, edit the query below so TimeGenerated is in the final results (in a summarize, add TimeGenerated = max(TimeGenerated)).

## Hijack Execution Flow - DLL Side-Loading

`hijack-execution-flow-dll-side-loading.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/FalconFriday/Analytic%20Rules/DLLSideLoading.yaml)

- Defender wants ReportId in the results to link each alert to its event and device. The converter couldn’t add it without changing what the query finds, so add it to the last summarize or project yourself. Without it, the alert is less precise.

## Ingress Tool Transfer - Certutil

`ingress-tool-transfer-certutil.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/FalconFriday/Analytic%20Rules/CertutilIngressToolTransfer.yaml)

- The rule looks at 14 days of data. With Defender tables, a rule only gets that much history if it runs every 24 hours, so it will. Alerts can come up to 1 day later than in Sentinel.

## Microsoft Entra ID Rare UserAgent App Sign-in

`microsoft-entra-id-rare-useragent-app-sign-in.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/FalconFriday/Analytic%20Rules/AzureADRareUserAgentAppSignin.yaml)

- Not fixed: the query drops TimeGenerated and the converter can’t safely add it back there. The rule still works, but each alert shows the whole lookback window instead of when the event happened. To fix it, edit the query below so TimeGenerated is in the final results (in a summarize, add TimeGenerated = max(TimeGenerated)).

## Password Spraying

`password-spraying.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/FalconFriday/Analytic%20Rules/PasswordSprayingWithMDE.yaml)

- The rule uses DeviceId (who the alert is about), but the query’s final results don’t have that column. The test script will fail it, and Defender can’t fill it in. Add it to the last project or summarize, or change the mapping.

## SMB/Windows Admin Shares

`smb-windows-admin-shares.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/FalconFriday/Analytic%20Rules/SMBWindowsAdminShares.yaml)

- Defender wants ReportId in the results to link each alert to its event and device. The converter couldn’t add it without changing what the query finds, so add it to the last summarize or project yourself. Without it, the alert is less precise.

## Suspicious parentprocess relationship - Office child processes.

`suspicious-parentprocess-relationship-office-child-processes.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/FalconFriday/Analytic%20Rules/SuspiciousParentProcessRelationship.yaml)

- Not fixed: the query drops Timestamp at “| project-rename” and the converter can’t safely add it back there. The rule still works, but each alert shows the whole lookback window instead of when the event happened. To fix it, edit the query below so Timestamp is in the final results (in a summarize, add Timestamp = max(Timestamp)).
