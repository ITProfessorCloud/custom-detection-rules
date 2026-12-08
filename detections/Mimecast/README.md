# Mimecast

13 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Mimecast/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Mimecast Audit - Logon Authentication Failed | High | every 30 minutes | [`mimecast-audit-logon-authentication-failed.json`](mimecast-audit-logon-authentication-failed.json) |
| Mimecast Data Leak Prevention - Hold | Informational | every 15 minutes | [`mimecast-data-leak-prevention-hold.json`](mimecast-data-leak-prevention-hold.json) |
| Mimecast Data Leak Prevention - Notifications | High | every 15 minutes | [`mimecast-data-leak-prevention-notifications.json`](mimecast-data-leak-prevention-notifications.json) |
| Mimecast Secure Email Gateway - Attachment Protect | High | every 15 minutes | [`mimecast-secure-email-gateway-attachment-protect.json`](mimecast-secure-email-gateway-attachment-protect.json) |
| Mimecast Secure Email Gateway - AV | Informational | every 15 minutes | [`mimecast-secure-email-gateway-av.json`](mimecast-secure-email-gateway-av.json) |
| Mimecast Secure Email Gateway - Impersonation Protect | High | every 15 minutes | [`mimecast-secure-email-gateway-impersonation-protect.json`](mimecast-secure-email-gateway-impersonation-protect.json) |
| Mimecast Secure Email Gateway - Internal Email Protect | High | every 15 minutes | [`mimecast-secure-email-gateway-internal-email-protect.json`](mimecast-secure-email-gateway-internal-email-protect.json) |
| Mimecast Secure Email Gateway - Spam Event Thread | Low | every 15 minutes | [`mimecast-secure-email-gateway-spam-event-thread.json`](mimecast-secure-email-gateway-spam-event-thread.json) |
| Mimecast Secure Email Gateway - URL Protect | High | every 15 minutes | [`mimecast-secure-email-gateway-url-protect.json`](mimecast-secure-email-gateway-url-protect.json) |
| Mimecast Secure Email Gateway - Virus | Informational | every 15 minutes | [`mimecast-secure-email-gateway-virus.json`](mimecast-secure-email-gateway-virus.json) |
| Mimecast Targeted Threat Protection - Attachment Protect | High | every 30 minutes | [`mimecast-targeted-threat-protection-attachment-protect.json`](mimecast-targeted-threat-protection-attachment-protect.json) |
| Mimecast Targeted Threat Protection - Impersonation Protect | High | every 30 minutes | [`mimecast-targeted-threat-protection-impersonation-protect.json`](mimecast-targeted-threat-protection-impersonation-protect.json) |
| Mimecast Targeted Threat Protection - URL Protect | High | every 30 minutes | [`mimecast-targeted-threat-protection-url-protect.json`](mimecast-targeted-threat-protection-url-protect.json) |
