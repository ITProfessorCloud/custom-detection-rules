# MimecastSEG

9 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/MimecastSEG/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Mimecast Data Leak Prevention - Hold | Informational | every 5 minutes | [`mimecast-data-leak-prevention-hold-2.json`](mimecast-data-leak-prevention-hold-2.json) |
| Mimecast Data Leak Prevention - Notifications | High | every 5 minutes | [`mimecast-data-leak-prevention-notifications-2.json`](mimecast-data-leak-prevention-notifications-2.json) |
| Mimecast Secure Email Gateway - Attachment Protect | High | every 5 minutes | [`mimecast-secure-email-gateway-attachment-protect-2.json`](mimecast-secure-email-gateway-attachment-protect-2.json) |
| Mimecast Secure Email Gateway - AV | Informational | every 5 minutes | [`mimecast-secure-email-gateway-av-2.json`](mimecast-secure-email-gateway-av-2.json) |
| Mimecast Secure Email Gateway - Impersonation Protect | High | every 5 minutes | [`mimecast-secure-email-gateway-impersonation-protect-2.json`](mimecast-secure-email-gateway-impersonation-protect-2.json) |
| Mimecast Secure Email Gateway - Internal Email Protect | High | every 5 minutes | [`mimecast-secure-email-gateway-internal-email-protect-2.json`](mimecast-secure-email-gateway-internal-email-protect-2.json) |
| Mimecast Secure Email Gateway - Spam Event Thread | Low | every 5 minutes | [`mimecast-secure-email-gateway-spam-event-thread-2.json`](mimecast-secure-email-gateway-spam-event-thread-2.json) |
| Mimecast Secure Email Gateway - URL Protect | High | every 5 minutes | [`mimecast-secure-email-gateway-url-protect-2.json`](mimecast-secure-email-gateway-url-protect-2.json) |
| Mimecast Secure Email Gateway - Virus | Informational | every 5 minutes | [`mimecast-secure-email-gateway-virus-2.json`](mimecast-secure-email-gateway-virus-2.json) |
