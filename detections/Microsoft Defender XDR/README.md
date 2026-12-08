# Microsoft Defender XDR

38 rules, ready for Defender. 2 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#microsoft-defender-xdr).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Microsoft%20Defender%20XDR/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Account Creation | Medium | every hour | [`account-creation.json`](account-creation.json) |
| AV detections related to SpringShell Vulnerability | High | every day | [`av-detections-related-to-springshell-vulnerability.json`](av-detections-related-to-springshell-vulnerability.json) |
| AV detections related to Tarrask malware | High | every day | [`av-detections-related-to-tarrask-malware.json`](av-detections-related-to-tarrask-malware.json) |
| AV detections related to Ukraine threats | High | every day | [`av-detections-related-to-ukraine-threats.json`](av-detections-related-to-ukraine-threats.json) |
| Bitsadmin Activity | Medium | every hour | [`bitsadmin-activity.json`](bitsadmin-activity.json) |
| C2-NamedPipe | High | every day | [`c2-namedpipe.json`](c2-namedpipe.json) |
| Clearing of forensic evidence from event logs using wevtutil | High | every day | [`clearing-of-forensic-evidence-from-event-logs-using-wevtutil.json`](clearing-of-forensic-evidence-from-event-logs-using-wevtutil.json) |
| Deimos Component Execution | High | every hour | [`deimos-component-execution.json`](deimos-component-execution.json) |
| Deletion of data on multiple drives using cipher exe | Medium | every hour | [`deletion-of-data-on-multiple-drives-using-cipher-exe.json`](deletion-of-data-on-multiple-drives-using-cipher-exe.json) |
| Detect Potential Kerberoast Activities | Medium | every hour | [`detect-potential-kerberoast-activities.json`](detect-potential-kerberoast-activities.json) |
| Detect Suspicious Commands Initiated by Webserver Processes | High | every hour | [`detect-suspicious-commands-initiated-by-webserver-processes.json`](detect-suspicious-commands-initiated-by-webserver-processes.json) |
| Disabling Security Services via Registry | Medium | every hour | [`disabling-security-services-via-registry.json`](disabling-security-services-via-registry.json) |
| Doppelpaymer Stop Services | High | every hour | [`doppelpaymer-stop-services.json`](doppelpaymer-stop-services.json) |
| DopplePaymer Procdump | High | every hour | [`dopplepaymer-procdump.json`](dopplepaymer-procdump.json) |
| Execution of software vulnerable to webp buffer overflow of CVE-2023-4863 | Informational | every hour | [`execution-of-software-vulnerable-to-webp-buffer-overflow-of-cve.json`](execution-of-software-vulnerable-to-webp-buffer-overflow-of-cve.json) |
| Files Copied to USB Drives | High | every hour | [`files-copied-to-usb-drives.json`](files-copied-to-usb-drives.json) |
| Imminent Ransomware | High | every hour | [`imminent-ransomware.json`](imminent-ransomware.json) |
| Java Executing cmd to run Powershell | High | every hour | [`java-executing-cmd-to-run-powershell.json`](java-executing-cmd-to-run-powershell.json) |
| LaZagne Credential Theft | Medium | every hour | [`lazagne-credential-theft.json`](lazagne-credential-theft.json) |
| Local Admin Group Changes | High | every hour | [`local-admin-group-changes.json`](local-admin-group-changes.json) |
| LSASS Credential Dumping with Procdump | High | every hour | [`lsass-credential-dumping-with-procdump.json`](lsass-credential-dumping-with-procdump.json) |
| MosaicLoader | High | every hour | [`mosaicloader.json`](mosaicloader.json) |
| Office Apps Launching Wscipt | Medium | every hour | [`office-apps-launching-wscipt.json`](office-apps-launching-wscipt.json) |
| Potential Build Process Compromise - MDE | Medium | every day | [`potential-build-process-compromise-mde.json`](potential-build-process-compromise-mde.json) |
| Qakbot Campaign Self Deletion | Medium | every hour | [`qakbot-campaign-self-deletion.json`](qakbot-campaign-self-deletion.json) |
| Qakbot Discovery Activies | Medium | every hour | [`qakbot-discovery-activies.json`](qakbot-discovery-activies.json) |
| Rare Process as a Service | Medium | every day | [`rare-process-as-a-service.json`](rare-process-as-a-service.json) |
| Regsvr32 Rundll32 Image Loads Abnormal Extension | High | every hour | [`regsvr32-rundll32-image-loads-abnormal-extension.json`](regsvr32-rundll32-image-loads-abnormal-extension.json) |
| Regsvr32 Rundll32 with Anomalous Parent Process | High | every hour | [`regsvr32-rundll32-with-anomalous-parent-process.json`](regsvr32-rundll32-with-anomalous-parent-process.json) |
| Remote File Creation with PsExec | High | every hour | [`remote-file-creation-with-psexec.json`](remote-file-creation-with-psexec.json) |
| Service Accounts Performing Remote PS | High | every hour | [`service-accounts-performing-remote-ps.json`](service-accounts-performing-remote-ps.json) |
| Shadow Copy Deletions | Medium | every hour | [`shadow-copy-deletions.json`](shadow-copy-deletions.json) |
| Stopping multiple processes using taskkill | Medium | every hour | [`stopping-multiple-processes-using-taskkill.json`](stopping-multiple-processes-using-taskkill.json) |
| SUNBURST and SUPERNOVA backdoor hashes | High | every day | [`sunburst-and-supernova-backdoor-hashes.json`](sunburst-and-supernova-backdoor-hashes.json) |
| SUNBURST network beacons | Medium | every day | [`sunburst-network-beacons.json`](sunburst-network-beacons.json) |
| SUNSPOT malware hashes | Medium | every day | [`sunspot-malware-hashes.json`](sunspot-malware-hashes.json) |
| TEARDROP memory-only dropper | High | every day | [`teardrop-memory-only-dropper.json`](teardrop-memory-only-dropper.json) |
| Unusual Volume of file deletion by users | High | every hour | [`unusual-volume-of-file-deletion-by-users.json`](unusual-volume-of-file-deletion-by-users.json) |

## Good to know

- **Rare Process as a Service**: Its event time comes from `ServiceProcessCreationTime`.
