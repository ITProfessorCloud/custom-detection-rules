# Endpoint Threat Protection Essentials

15 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Endpoint%20Threat%20Protection%20Essentials/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Base64 encoded Windows process command-lines | Medium | every day | [`base64-encoded-windows-process-command-lines.json`](base64-encoded-windows-process-command-lines.json) |
| CertUtil Used for File Download (Living off the Land) | High | every hour | [`certutil-used-for-file-download-living-off-the-land.json`](certutil-used-for-file-download-living-off-the-land.json) |
| Detecting Macro Invoking ShellBrowserWindow COM Objects | Medium | every hour | [`detecting-macro-invoking-shellbrowserwindow-com-objects.json`](detecting-macro-invoking-shellbrowserwindow-com-objects.json) |
| Dumping LSASS Process Into a File | High | every hour | [`dumping-lsass-process-into-a-file.json`](dumping-lsass-process-into-a-file.json) |
| Lateral Movement via DCOM | Medium | every hour | [`lateral-movement-via-dcom.json`](lateral-movement-via-dcom.json) |
| Malware in the recycle bin | Medium | every day | [`malware-in-the-recycle-bin.json`](malware-in-the-recycle-bin.json) |
| Potential Remote Desktop Tunneling | Medium | every hour | [`potential-remote-desktop-tunneling.json`](potential-remote-desktop-tunneling.json) |
| Process executed from binary hidden in Base64 encoded file | Medium | every day | [`process-executed-from-binary-hidden-in-base64-encoded-file.json`](process-executed-from-binary-hidden-in-base64-encoded-file.json) |
| Registry Persistence via AppCert DLL Modification | Medium | every hour | [`registry-persistence-via-appcert-dll-modification.json`](registry-persistence-via-appcert-dll-modification.json) |
| Registry Persistence via AppInit DLLs Modification | Medium | every hour | [`registry-persistence-via-appinit-dlls-modification.json`](registry-persistence-via-appinit-dlls-modification.json) |
| Security Event log cleared | Medium | every day | [`security-event-log-cleared.json`](security-event-log-cleared.json) |
| Suspicious Powershell Commandlet Executed | Medium | every hour | [`suspicious-powershell-commandlet-executed.json`](suspicious-powershell-commandlet-executed.json) |
| WDigest downgrade attack | Medium | every hour | [`wdigest-downgrade-attack.json`](wdigest-downgrade-attack.json) |
| Windows Binaries Executed from Non-Default Directory | Medium | every hour | [`windows-binaries-executed-from-non-default-directory.json`](windows-binaries-executed-from-non-default-directory.json) |
| Windows Binaries Lolbins Renamed | Medium | every hour | [`windows-binaries-lolbins-renamed.json`](windows-binaries-lolbins-renamed.json) |
