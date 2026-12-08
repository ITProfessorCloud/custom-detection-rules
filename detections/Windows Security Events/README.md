# Windows Security Events

16 rules, ready for Defender. 5 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#windows-security-events).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Windows%20Security%20Events/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| AD FS Remote Auth Sync Connection | Medium | every day | [`ad-fs-remote-auth-sync-connection.json`](ad-fs-remote-auth-sync-connection.json) |
| Excessive Windows Logon Failures | Low | every day | [`excessive-windows-logon-failures.json`](excessive-windows-logon-failures.json) |
| Gain Code Execution on ADFS Server via SMB + Remote Service or Scheduled Task | Medium | every day | [`gain-code-execution-on-adfs-server-via-smb-remote-service-or-sch.json`](gain-code-execution-on-adfs-server-via-smb-remote-service-or-sch.json) |
| Microsoft Entra ID Local Device Join Information and Transport Key Registry Keys Access | Medium | every day | [`microsoft-entra-id-local-device-join-information-and-transport-k.json`](microsoft-entra-id-local-device-join-information-and-transport-k.json) |
| New EXE deployed via Default Domain or Default Domain Controller Policies | High | every day | [`new-exe-deployed-via-default-domain-or-default-domain-controller.json`](new-exe-deployed-via-default-domain-or-default-domain-controller.json) |
| Non Domain Controller Active Directory Replication | High | every day | [`non-domain-controller-active-directory-replication.json`](non-domain-controller-active-directory-replication.json) |
| NRT Base64 Encoded Windows Process Command-lines | Medium | every hour | [`nrt-base64-encoded-windows-process-command-lines.json`](nrt-base64-encoded-windows-process-command-lines.json) |
| NRT Process executed from binary hidden in Base64 encoded file | Medium | every hour | [`nrt-process-executed-from-binary-hidden-in-base64-encoded-file.json`](nrt-process-executed-from-binary-hidden-in-base64-encoded-file.json) |
| NRT Security Event log cleared | Medium | every hour | [`nrt-security-event-log-cleared.json`](nrt-security-event-log-cleared.json) |
| Potential Fodhelper UAC Bypass | Medium | every hour | [`potential-fodhelper-uac-bypass.json`](potential-fodhelper-uac-bypass.json) |
| Potential re-named sdelete usage | Low | every hour | [`potential-re-named-sdelete-usage.json`](potential-re-named-sdelete-usage.json) |
| Process Execution Frequency Anomaly | Medium | every day | [`process-execution-frequency-anomaly.json`](process-execution-frequency-anomaly.json) |
| Sdelete deployed via GPO and run recursively | Medium | every day | [`sdelete-deployed-via-gpo-and-run-recursively.json`](sdelete-deployed-via-gpo-and-run-recursively.json) |
| SecurityEvent - Multiple authentication failures followed by a success | Low | every hour | [`securityevent-multiple-authentication-failures-followed-by-a-suc.json`](securityevent-multiple-authentication-failures-followed-by-a-suc.json) |
| Starting or Stopping HealthService to Avoid Detection | Medium | every day | [`starting-or-stopping-healthservice-to-avoid-detection.json`](starting-or-stopping-healthservice-to-avoid-detection.json) |
| WMI Spawning Suspicious Child Process (Living off the Land) | High | every hour | [`wmi-spawning-suspicious-child-process-living-off-the-land.json`](wmi-spawning-suspicious-child-process-living-off-the-land.json) |
