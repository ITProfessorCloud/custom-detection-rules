# CiscoSEG

11 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/CiscoSEG/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Cisco SEG - DLP policy violation | Medium | every hour | [`cisco-seg-dlp-policy-violation.json`](cisco-seg-dlp-policy-violation.json) |
| Cisco SEG - Malicious attachment not blocked | High | every 10 minutes | [`cisco-seg-malicious-attachment-not-blocked.json`](cisco-seg-malicious-attachment-not-blocked.json) |
| Cisco SEG - Multiple large emails sent to external recipient | Medium | every hour | [`cisco-seg-multiple-large-emails-sent-to-external-recipient.json`](cisco-seg-multiple-large-emails-sent-to-external-recipient.json) |
| Cisco SEG - Multiple suspiciuos attachments received | High | every hour | [`cisco-seg-multiple-suspiciuos-attachments-received.json`](cisco-seg-multiple-suspiciuos-attachments-received.json) |
| Cisco SEG - Possible outbreak | Medium | every hour | [`cisco-seg-possible-outbreak.json`](cisco-seg-possible-outbreak.json) |
| Cisco SEG - Potential phishing link | Medium | every hour | [`cisco-seg-potential-phishing-link.json`](cisco-seg-potential-phishing-link.json) |
| Cisco SEG - Suspicious link | High | every 15 minutes | [`cisco-seg-suspicious-link.json`](cisco-seg-suspicious-link.json) |
| Cisco SEG - Suspicious sender domain | Medium | every hour | [`cisco-seg-suspicious-sender-domain.json`](cisco-seg-suspicious-sender-domain.json) |
| Cisco SEG - Unexpected attachment | High | every hour | [`cisco-seg-unexpected-attachment.json`](cisco-seg-unexpected-attachment.json) |
| Cisco SEG - Unexpected link | Medium | every hour | [`cisco-seg-unexpected-link.json`](cisco-seg-unexpected-link.json) |
| Cisco SEG - Unscannable attacment | Medium | every hour | [`cisco-seg-unscannable-attacment.json`](cisco-seg-unscannable-attacment.json) |
