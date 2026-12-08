# CiscoUmbrella

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/CiscoUmbrella/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Cisco Cloud Security - Connection to non-corporate private network | Medium | every 10 minutes | [`cisco-cloud-security-connection-to-non-corporate-private-network.json`](cisco-cloud-security-connection-to-non-corporate-private-network.json) |
| Cisco Cloud Security - Connection to Unpopular Website Detected | Medium | every day | [`cisco-cloud-security-connection-to-unpopular-website-detected.json`](cisco-cloud-security-connection-to-unpopular-website-detected.json) |
| Cisco Cloud Security - Crypto Miner User-Agent Detected | Medium | every 15 minutes | [`cisco-cloud-security-crypto-miner-user-agent-detected.json`](cisco-cloud-security-crypto-miner-user-agent-detected.json) |
| Cisco Cloud Security - Empty User Agent Detected | Medium | every 15 minutes | [`cisco-cloud-security-empty-user-agent-detected.json`](cisco-cloud-security-empty-user-agent-detected.json) |
| Cisco Cloud Security - Hack Tool User-Agent Detected | Medium | every 15 minutes | [`cisco-cloud-security-hack-tool-user-agent-detected.json`](cisco-cloud-security-hack-tool-user-agent-detected.json) |
| Cisco Cloud Security - Rare User Agent Detected | Medium | every day | [`cisco-cloud-security-rare-user-agent-detected.json`](cisco-cloud-security-rare-user-agent-detected.json) |
| Cisco Cloud Security - Request Allowed to harmful/malicious URI category | Medium | every 10 minutes | [`cisco-cloud-security-request-allowed-to-harmful-malicious-uri-ca.json`](cisco-cloud-security-request-allowed-to-harmful-malicious-uri-ca.json) |
| Cisco Cloud Security - Request to blocklisted file type | Medium | every 10 minutes | [`cisco-cloud-security-request-to-blocklisted-file-type.json`](cisco-cloud-security-request-to-blocklisted-file-type.json) |
| Cisco Cloud Security - URI contains IP address | Medium | every 10 minutes | [`cisco-cloud-security-uri-contains-ip-address.json`](cisco-cloud-security-uri-contains-ip-address.json) |
| Cisco Cloud Security - Windows PowerShell User-Agent Detected | Medium | every 15 minutes | [`cisco-cloud-security-windows-powershell-user-agent-detected.json`](cisco-cloud-security-windows-powershell-user-agent-detected.json) |
