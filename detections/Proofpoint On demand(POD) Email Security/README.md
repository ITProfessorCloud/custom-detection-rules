# Proofpoint On demand(POD) Email Security

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Proofpoint%20On%20demand(POD)%20Email%20Security/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| ProofpointPOD - Binary file in attachment | Medium | every 10 minutes | [`proofpointpod-binary-file-in-attachment.json`](proofpointpod-binary-file-in-attachment.json) |
| ProofpointPOD - Email sender in TI list | Medium | every day | [`proofpointpod-email-sender-in-ti-list.json`](proofpointpod-email-sender-in-ti-list.json) |
| ProofpointPOD - Email sender IP in TI list | Medium | every day | [`proofpointpod-email-sender-ip-in-ti-list.json`](proofpointpod-email-sender-ip-in-ti-list.json) |
| ProofpointPOD - High risk message not discarded | Low | every 10 minutes | [`proofpointpod-high-risk-message-not-discarded.json`](proofpointpod-high-risk-message-not-discarded.json) |
| ProofpointPOD - Multiple archived attachments to the same recipient | Medium | every 30 minutes | [`proofpointpod-multiple-archived-attachments-to-the-same-recipien.json`](proofpointpod-multiple-archived-attachments-to-the-same-recipien.json) |
| ProofpointPOD - Multiple large emails to the same recipient | Medium | every 30 minutes | [`proofpointpod-multiple-large-emails-to-the-same-recipient.json`](proofpointpod-multiple-large-emails-to-the-same-recipient.json) |
| ProofpointPOD - Multiple protected emails to unknown recipient | Medium | every 30 minutes | [`proofpointpod-multiple-protected-emails-to-unknown-recipient.json`](proofpointpod-multiple-protected-emails-to-unknown-recipient.json) |
| ProofpointPOD - Possible data exfiltration to private email | Medium | every 10 minutes | [`proofpointpod-possible-data-exfiltration-to-private-email.json`](proofpointpod-possible-data-exfiltration-to-private-email.json) |
| ProofpointPOD - Suspicious attachment | Medium | every 10 minutes | [`proofpointpod-suspicious-attachment.json`](proofpointpod-suspicious-attachment.json) |
| ProofpointPOD - Weak ciphers | Low | every hour | [`proofpointpod-weak-ciphers.json`](proofpointpod-weak-ciphers.json) |
