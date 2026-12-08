# Microsoft Defender XDR: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Possible Phishing with CSL and Network Sessions

`possible-phishing-with-csl-and-network-sessions.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Microsoft%20Defender%20XDR/Analytic%20Rules/PossiblePhishingwithCSL%26NetworkSession.yaml)

- Defender wants ReportId and DeviceId in the results to link each alert to its event and device. The converter couldn’t add them without changing what the query finds, so add them to the last summarize or project yourself. Without them, the alert is less precise.

## Potential Ransomware activity related to Cobalt Strike

`potential-ransomware-activity-related-to-cobalt-strike.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Microsoft%20Defender%20XDR/Analytic%20Rules/Ransomware/PotentialCobaltStrikeRansomwareActivity.yaml)

- Defender wants ReportId and DeviceId in the results to link each alert to its event and device. The converter couldn’t add them without changing what the query finds, so add them to the last summarize or project yourself. Without them, the alert is less precise.

## Rare Process as a Service

`rare-process-as-a-service.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Microsoft%20Defender%20XDR/Analytic%20Rules/Persistence/RareProcessAsService.yaml)

- The final results drop TimeGenerated. The converter added “| extend TimeGenerated = todatetime(ServiceProcessCreationTime)” at the end, because ServiceProcessCreationTime is the only time column left. Check that’s the time you want each alert to show; if not, change it in the query below.
