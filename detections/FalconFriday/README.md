# FalconFriday

24 rules, ready for Defender. 6 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#falconfriday).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/FalconFriday/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Access Token Manipulation - Create Process with Token | Medium | every hour | [`access-token-manipulation-create-process-with-token.json`](access-token-manipulation-create-process-with-token.json) |
| ASR Bypassing Writing Executable Content | Medium | every hour | [`asr-bypassing-writing-executable-content.json`](asr-bypassing-writing-executable-content.json) |
| Certified Pre-Owned - backup of CA private key - rule 1 | Medium | every hour | [`certified-pre-owned-backup-of-ca-private-key-rule-1.json`](certified-pre-owned-backup-of-ca-private-key-rule-1.json) |
| Certified Pre-Owned - backup of CA private key - rule 2 | Medium | every hour | [`certified-pre-owned-backup-of-ca-private-key-rule-2.json`](certified-pre-owned-backup-of-ca-private-key-rule-2.json) |
| Certified Pre-Owned - TGTs requested with certificate authentication | Medium | every hour | [`certified-pre-owned-tgts-requested-with-certificate-authenticati.json`](certified-pre-owned-tgts-requested-with-certificate-authenticati.json) |
| Component Object Model Hijacking - Vault7 trick | Medium | every hour | [`component-object-model-hijacking-vault7-trick.json`](component-object-model-hijacking-vault7-trick.json) |
| DCOM Lateral Movement | Medium | every hour | [`dcom-lateral-movement.json`](dcom-lateral-movement.json) |
| Detect .NET runtime being loaded in JScript for code execution | Medium | every hour | [`detect-net-runtime-being-loaded-in-jscript-for-code-execution.json`](detect-net-runtime-being-loaded-in-jscript-for-code-execution.json) |
| Detecting UAC bypass - ChangePK and SLUI registry tampering | Medium | every hour | [`detecting-uac-bypass-changepk-and-slui-registry-tampering.json`](detecting-uac-bypass-changepk-and-slui-registry-tampering.json) |
| Detecting UAC bypass - elevated COM interface | Medium | every hour | [`detecting-uac-bypass-elevated-com-interface.json`](detecting-uac-bypass-elevated-com-interface.json) |
| Detecting UAC bypass - modify Windows Store settings | Medium | every hour | [`detecting-uac-bypass-modify-windows-store-settings.json`](detecting-uac-bypass-modify-windows-store-settings.json) |
| Disable or Modify Windows Defender | Medium | every hour | [`disable-or-modify-windows-defender.json`](disable-or-modify-windows-defender.json) |
| Excessive share permissions | Medium | every hour | [`excessive-share-permissions.json`](excessive-share-permissions.json) |
| Expired access credentials being used in Azure | Medium | every day | [`expired-access-credentials-being-used-in-azure.json`](expired-access-credentials-being-used-in-azure.json) |
| Ingress Tool Transfer - Certutil | Low | every day | [`ingress-tool-transfer-certutil.json`](ingress-tool-transfer-certutil.json) |
| Match Legitimate Name or Location - 2 | Medium | every hour | [`match-legitimate-name-or-location-2.json`](match-legitimate-name-or-location-2.json) |
| Microsoft Entra ID UserAgent OS Missmatch | Medium | every day | [`microsoft-entra-id-useragent-os-missmatch.json`](microsoft-entra-id-useragent-os-missmatch.json) |
| Office ASR rule triggered from browser spawned office process. | Medium | every hour | [`office-asr-rule-triggered-from-browser-spawned-office-process.json`](office-asr-rule-triggered-from-browser-spawned-office-process.json) |
| Oracle suspicious command execution | Medium | every hour | [`oracle-suspicious-command-execution.json`](oracle-suspicious-command-execution.json) |
| Remote Desktop Protocol - SharpRDP | Medium | every hour | [`remote-desktop-protocol-sharprdp.json`](remote-desktop-protocol-sharprdp.json) |
| Rename System Utilities | Medium | every day | [`rename-system-utilities.json`](rename-system-utilities.json) |
| Suspicious named pipes | Medium | every hour | [`suspicious-named-pipes.json`](suspicious-named-pipes.json) |
| Suspicious Process Injection from Office application | Medium | every hour | [`suspicious-process-injection-from-office-application.json`](suspicious-process-injection-from-office-application.json) |
| Trusted Developer Utilities Proxy Execution | Medium | every hour | [`trusted-developer-utilities-proxy-execution.json`](trusted-developer-utilities-proxy-execution.json) |

## Good to know

- **Ingress Tool Transfer - Certutil**: It needs more history than an hourly rule gets, so it runs every day.
