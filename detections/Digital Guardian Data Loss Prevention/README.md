# Digital Guardian Data Loss Prevention

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Digital%20Guardian%20Data%20Loss%20Prevention/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Digital Guardian - Bulk exfiltration to external domain | Medium | every hour | [`digital-guardian-bulk-exfiltration-to-external-domain.json`](digital-guardian-bulk-exfiltration-to-external-domain.json) |
| Digital Guardian - Exfiltration to external domain | Medium | every hour | [`digital-guardian-exfiltration-to-external-domain.json`](digital-guardian-exfiltration-to-external-domain.json) |
| Digital Guardian - Exfiltration to online fileshare | High | every hour | [`digital-guardian-exfiltration-to-online-fileshare.json`](digital-guardian-exfiltration-to-online-fileshare.json) |
| Digital Guardian - Exfiltration to private email | High | every hour | [`digital-guardian-exfiltration-to-private-email.json`](digital-guardian-exfiltration-to-private-email.json) |
| Digital Guardian - Exfiltration using DNS protocol | High | every hour | [`digital-guardian-exfiltration-using-dns-protocol.json`](digital-guardian-exfiltration-using-dns-protocol.json) |
| Digital Guardian - Incident with not blocked action | High | every hour | [`digital-guardian-incident-with-not-blocked-action.json`](digital-guardian-incident-with-not-blocked-action.json) |
| Digital Guardian - Multiple incidents from user | High | every hour | [`digital-guardian-multiple-incidents-from-user.json`](digital-guardian-multiple-incidents-from-user.json) |
| Digital Guardian - Possible SMTP protocol abuse | High | every hour | [`digital-guardian-possible-smtp-protocol-abuse.json`](digital-guardian-possible-smtp-protocol-abuse.json) |
| Digital Guardian - Sensitive data transfer over insecure channel | Medium | every hour | [`digital-guardian-sensitive-data-transfer-over-insecure-channel.json`](digital-guardian-sensitive-data-transfer-over-insecure-channel.json) |
| Digital Guardian - Unexpected protocol | High | every hour | [`digital-guardian-unexpected-protocol.json`](digital-guardian-unexpected-protocol.json) |
