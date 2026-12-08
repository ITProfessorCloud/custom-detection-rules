# Silverfort

20 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Silverfort/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Silverfort - AS-REP roasting | High | every 15 minutes | [`silverfort-as-rep-roasting.json`](silverfort-as-rep-roasting.json) |
| Silverfort - Authentication input injection | High | every 15 minutes | [`silverfort-authentication-input-injection.json`](silverfort-authentication-input-injection.json) |
| Silverfort - Certifried Incident | High | every 15 minutes | [`silverfort-certifried-incident.json`](silverfort-certifried-incident.json) |
| Silverfort - Credential scanning | High | every 15 minutes | [`silverfort-credential-scanning.json`](silverfort-credential-scanning.json) |
| Silverfort - Denied MFA with risk indicators | High | every 15 minutes | [`silverfort-denied-mfa-with-risk-indicators.json`](silverfort-denied-mfa-with-risk-indicators.json) |
| Silverfort - Domain controller log cleared | High | every 15 minutes | [`silverfort-domain-controller-log-cleared.json`](silverfort-domain-controller-log-cleared.json) |
| Silverfort - Impossible travel | High | every 15 minutes | [`silverfort-impossible-travel.json`](silverfort-impossible-travel.json) |
| Silverfort - Kerberoasting | High | every 15 minutes | [`silverfort-kerberoasting.json`](silverfort-kerberoasting.json) |
| Silverfort - Kerberos checksum mismatch | High | every 15 minutes | [`silverfort-kerberos-checksum-mismatch.json`](silverfort-kerberos-checksum-mismatch.json) |
| Silverfort - Lateral movement | High | every 15 minutes | [`silverfort-lateral-movement.json`](silverfort-lateral-movement.json) |
| Silverfort - Lateral movement target discovery | High | every 15 minutes | [`silverfort-lateral-movement-target-discovery.json`](silverfort-lateral-movement-target-discovery.json) |
| Silverfort - Log4Shell Incident | High | every 15 minutes | [`silverfort-log4shell-incident.json`](silverfort-log4shell-incident.json) |
| Silverfort - Malicious IPAddress authentication | High | every 15 minutes | [`silverfort-malicious-ipaddress-authentication.json`](silverfort-malicious-ipaddress-authentication.json) |
| Silverfort - NoPacBreach Incident | High | every 15 minutes | [`silverfort-nopacbreach-incident.json`](silverfort-nopacbreach-incident.json) |
| Silverfort - NTDS.dit extraction | High | every 15 minutes | [`silverfort-ntds-dit-extraction.json`](silverfort-ntds-dit-extraction.json) |
| Silverfort - Privileged group membership addition | High | every 15 minutes | [`silverfort-privileged-group-membership-addition.json`](silverfort-privileged-group-membership-addition.json) |
| Silverfort - Remote service installation | High | every 15 minutes | [`silverfort-remote-service-installation.json`](silverfort-remote-service-installation.json) |
| Silverfort - Repeated denied MFA prompts | High | every 15 minutes | [`silverfort-repeated-denied-mfa-prompts.json`](silverfort-repeated-denied-mfa-prompts.json) |
| Silverfort - SMB share enumeration | High | every 15 minutes | [`silverfort-smb-share-enumeration.json`](silverfort-smb-share-enumeration.json) |
| Silverfort - UserBruteForce Incident | High | every 15 minutes | [`silverfort-userbruteforce-incident.json`](silverfort-userbruteforce-incident.json) |
