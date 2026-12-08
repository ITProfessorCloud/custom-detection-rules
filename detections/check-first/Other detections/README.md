# Other detections: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## A client made a web request to a potentially harmful file (ASIM Web Session schema)

`a-client-made-a-web-request-to-a-potentially-harmful-file-asim-w.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/ASimWebSession/PotentiallyHarmfulFileTypes.yaml)

- It uses a Sentinel watchlist. The test run tells you if Defender can read it.
- The rule uses requestedFileExtension (custom details), but the query’s final results don’t have that column. The test script will fail it, and Defender can’t fill it in. Add it to the last project or summarize, or change the mapping.

## A host is potentially running a crypto miner (ASIM Web Session schema)

`a-host-is-potentially-running-a-crypto-miner-asim-web-session-sc.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/ASimWebSession/UnusualUACryptoMiners.yaml)

- It uses a Sentinel watchlist. The test run tells you if Defender can read it.

## A host is potentially running a hacking tool (ASIM Web Session schema)

`a-host-is-potentially-running-a-hacking-tool-asim-web-session-sc.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/ASimWebSession/UnusualUAHackTool.yaml)

- It uses a Sentinel watchlist. The test run tells you if Defender can read it.

## A host is potentially running PowerShell to send HTTP(S) requests (ASIM Web Session schema)

`a-host-is-potentially-running-powershell-to-send-http-s-requests.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/ASimWebSession/UnusualUAPowershell.yaml)

- It uses a Sentinel watchlist. The test run tells you if Defender can read it.

## ADFS DKM Master Key Export

`adfs-dkm-master-key-export.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/MultipleDataSources/ADFS-DKM-MasterKey-Export.yaml)

- Defender wants ReportId and DeviceId in the results to link each alert to its event and device. The converter couldn’t add them without changing what the query finds, so add them to the last summarize or project yourself. Without them, the alert is less precise.

## Anomalous login followed by Teams action

`anomalous-login-followed-by-teams-action.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/MultipleDataSources/AnomalousIPUsageFollowedByTeamsAction.yaml)

- Not fixed: the query drops TimeGenerated and the converter can’t safely add it back there. The rule still works, but each alert shows the whole lookback window instead of when the event happened. To fix it, edit the query below so TimeGenerated is in the final results (in a summarize, add TimeGenerated = max(TimeGenerated)).

## AppServices AV Scan Failure

`appservices-av-scan-failure.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/AzureAppServices/AVScan_Failure.yaml)

- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.

## AppServices AV Scan with Infected Files

`appservices-av-scan-with-infected-files.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/AzureAppServices/AVScan_Infected_Files_Found.yaml)

- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.

## Audit policy manipulation using auditpol utility

`audit-policy-manipulation-using-auditpol-utility.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/MultipleDataSources/AuditPolicyManipulation_using_auditpol.yaml)

- Defender wants ReportId and DeviceId in the results to link each alert to its event and device. The converter couldn’t add them without changing what the query finds, so add them to the last summarize or project yourself. Without them, the alert is less precise.

## Authentication Attempt from New Country

`authentication-attempt-from-new-country.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/SigninLogs/AuthenticationAttemptfromNewCountry.yaml)

- Not fixed: the query drops TimeGenerated and the converter can’t safely add it back there. The rule still works, but each alert shows the whole lookback window instead of when the event happened. To fix it, edit the query below so TimeGenerated is in the final results (in a summarize, add TimeGenerated = max(TimeGenerated)).

## AV detections related to Dev-0530 actors

`av-detections-related-to-dev-0530-actors.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/SecurityAlert/Dev-0530AVHits.yaml)

- Defender wants ReportId in the results to link each alert to its event and device. The converter couldn’t add it without changing what the query finds, so add it to the last summarize or project yourself. Without it, the alert is less precise.

## Azure VM Run Command operations executing a unique PowerShell script

`azure-vm-run-command-operations-executing-a-unique-powershell-sc.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/AzureActivity/RareRunCommandPowerShellScript.yaml)

- Defender wants ReportId and DeviceId in the results to link each alert to its event and device. The converter couldn’t add them without changing what the query finds, so add them to the last summarize or project yourself. Without them, the alert is less precise.

## CreepyDrive request URL sequence

`creepydrive-request-url-sequence.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/CommonSecurityLog/CreepyDriveRequestSequence.yaml)

- Not fixed: the query drops TimeGenerated at “| evaluate” and the converter can’t safely add it back there. The rule still works, but each alert shows the whole lookback window instead of when the event happened. To fix it, edit the query below so TimeGenerated is in the final results (in a summarize, add TimeGenerated = max(TimeGenerated)).

## Email access via active sync

`email-access-via-active-sync.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/MultipleDataSources/EmailAccessviaActiveSync.yaml)

- Defender wants ReportId and DeviceId in the results to link each alert to its event and device. The converter couldn’t add them without changing what the query finds, so add them to the last summarize or project yourself. Without them, the alert is less precise.

## Europium - Hash and IP IOCs - September 2022

`europium-hash-and-ip-iocs-september-2022.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/MultipleDataSources/EUROPIUM%20_September2022.yaml)

- Defender wants ReportId in the results to link each alert to its event and device. The converter couldn’t add it without changing what the query finds, so add it to the last summarize or project yourself. Without it, the alert is less precise.

## External User Access Enabled

`external-user-access-enabled.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/ZoomLogs/ExternalUserAccess.yaml)

- Sentinel looked back 1 day and the query has no time filter of its own, so each run now sees 30 days of data. Add a time filter if that changes what it should find.

## Identify Mango Sandstorm powershell commands

`identify-mango-sandstorm-powershell-commands.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/MultipleDataSources/powershell_MangoSandstorm.yaml)

- Defender wants ReportId and DeviceId in the results to link each alert to its event and device. The converter couldn’t add them without changing what the query finds, so add them to the last summarize or project yourself. Without them, the alert is less precise.

## IP address of Windows host encoded in web request

`ip-address-of-windows-host-encoded-in-web-request.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/MultipleDataSources/B64IPInURLFromMDE.yaml)

- Defender wants ReportId and DeviceId in the results to link each alert to its event and device. The converter couldn’t add them without changing what the query finds, so add them to the last summarize or project yourself. Without them, the alert is less precise.

## Mass Download & copy to USB device by single user

`mass-download-copy-to-usb-device-by-single-user.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/SecurityAlert/Massdownload_USBFileCopy.yaml)

- Defender wants ReportId in the results to link each alert to its event and device. The converter couldn’t add it without changing what the query finds, so add it to the last summarize or project yourself. Without it, the alert is less precise.

## Mercury - Domain, Hash and IP IOCs - August 2022

`mercury-domain-hash-and-ip-iocs-august-2022.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/MultipleDataSources/Mercury_Log4j_August2022.yaml)

- Defender wants ReportId in the results to link each alert to its event and device. The converter couldn’t add it without changing what the query finds, so add it to the last summarize or project yourself. Without it, the alert is less precise.

## NRT Malicious Inbox Rule

`nrt-malicious-inbox-rule.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/OfficeActivity/NRT_Malicious_Inbox_Rule.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because it uses let, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.

## NRT Multiple users email forwarded to same destination

`nrt-multiple-users-email-forwarded-to-same-destination.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/OfficeActivity/NRT_Office_MailForwarding.yaml)

- If creating it fails with a vague 400 error, the cause is usually tostring() on a dynamic column. Choose Every hour below and try again.
- UserId (mapped as the alert’s user) is built with make_set or make_list, so it holds a list such as ["a","b"], not one value. An entity needs one value, so that user most likely won’t show on the alert (it didn’t in Sentinel either). To fix it, map a column that holds one user, or add it to the summarize’s “by” so each row has one.

## Potential Kerberoasting

`potential-kerberoasting.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/SecurityEvent/PotentialKerberoast.yaml)

- The final results drop TimeGenerated. The converter added “| extend TimeGenerated = todatetime(EndTime)” at the end, because EndTime is the only time column left. Check that’s the time you want each alert to show; if not, change it in the query below.

## Prestige ransomware IOCs Oct 2022

`prestige-ransomware-iocs-oct-2022.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/MultipleDataSources/PrestigeRansomwareIOCsOct22.yaml)

- Defender wants ReportId in the results to link each alert to its event and device. The converter couldn’t add it without changing what the query finds, so add it to the last summarize or project yourself. Without it, the alert is less precise.

## RDP Nesting

`rdp-nesting.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/SecurityEvent/RDP_Nesting.yaml)

- The final results drop TimeGenerated. The converter added “| extend TimeGenerated = todatetime(FirstHopLastSeen)” at the end, because FirstHopLastSeen is the only time column left. Check that’s the time you want each alert to show; if not, change it in the query below.
- Defender wants ReportId and DeviceId in the results to link each alert to its event and device. The converter couldn’t add them without changing what the query finds, so add them to the last summarize or project yourself. Without them, the alert is less precise.

## Sdelete deployed via GPO and run recursively (ASIM Version)

`sdelete-deployed-via-gpo-and-run-recursively-asim-version.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/ASimProcess/SdeletedeployedviaGPOandrunrecursively(ASIMVersion).yaml)

- Not fixed: the query drops TimeGenerated and the converter can’t safely add it back there. The rule still works, but each alert shows the whole lookback window instead of when the event happened. To fix it, edit the query below so TimeGenerated is in the final results (in a summarize, add TimeGenerated = max(TimeGenerated)).

## Security Service Registry ACL Modification

`security-service-registry-acl-modification.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/MultipleDataSources/SecurityServiceRegistryACLModification.yaml)

- Defender wants ReportId and DeviceId in the results to link each alert to its event and device. The converter couldn’t add them without changing what the query finds, so add them to the last summarize or project yourself. Without them, the alert is less precise.

## Sign-ins from IPs that attempt sign-ins to disabled accounts (Uses Authentication Normalization)

`sign-ins-from-ips-that-attempt-sign-ins-to-disabled-accounts-use.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/ASimAuthentication/imSigninAttemptsByIPviaDisabledAccounts.yaml)

- The final results drop TimeGenerated. The converter added “| extend TimeGenerated = todatetime(EndTime)” at the end, because EndTime is the only time column left. Check that’s the time you want each alert to show; if not, change it in the query below.

## Star Blizzard C2 Domains August 2022

`star-blizzard-c2-domains-august-2022.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/MultipleDataSources/StarBlizzardDomainsAugust2022.yaml)

- Defender wants ReportId and DeviceId in the results to link each alert to its event and device. The converter couldn’t add them without changing what the query finds, so add them to the last summarize or project yourself. Without them, the alert is less precise.

## Suspicious link sharing pattern

`suspicious-link-sharing-pattern.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/ZoomLogs/SupiciousLinkSharing.yaml)

- Sentinel looked back 1 day and the query has no time filter of its own, so each run now sees 30 days of data. Add a time filter if that changes what it should find.

## Unusual identity creation using exchange powershell

`unusual-identity-creation-using-exchange-powershell.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/MultipleDataSources/EuropiumUnusualIdentity.yaml)

- Defender wants ReportId and DeviceId in the results to link each alert to its event and device. The converter couldn’t add them without changing what the query finds, so add them to the last summarize or project yourself. Without them, the alert is less precise.

## Zoom E2E Encryption Disabled

`zoom-e2e-encryption-disabled.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/ZoomLogs/E2EEDisbaled.yaml)

- Sentinel looked back 1 day and the query has no time filter of its own, so each run now sees 30 days of data. Add a time filter if that changes what it should find.
