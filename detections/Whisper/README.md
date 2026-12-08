# Whisper

8 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Whisper/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Whisper Security - ASN Reputation Degradation | Medium | every hour | [`whisper-security-asn-reputation-degradation.json`](whisper-security-asn-reputation-degradation.json) |
| Whisper Security - BGP Route Anomaly with Traffic Spike | High | every 15 minutes | [`whisper-security-bgp-route-anomaly-with-traffic-spike.json`](whisper-security-bgp-route-anomaly-with-traffic-spike.json) |
| Whisper Security - C2 Communication Detection | High | every 5 minutes | [`whisper-security-c2-communication-detection.json`](whisper-security-c2-communication-detection.json) |
| Whisper Security - Co-Hosted Malware Cluster Detection | High | every hour | [`whisper-security-co-hosted-malware-cluster-detection.json`](whisper-security-co-hosted-malware-cluster-detection.json) |
| Whisper Security - Domain Registrar Change Anomaly | Medium | every hour | [`whisper-security-domain-registrar-change-anomaly.json`](whisper-security-domain-registrar-change-anomaly.json) |
| Whisper Security - Newly Registered Domain on Threat ASN | High | every hour | [`whisper-security-newly-registered-domain-on-threat-asn.json`](whisper-security-newly-registered-domain-on-threat-asn.json) |
| Whisper Security - SPF Record Unauthorized Include Detection | High | every hour | [`whisper-security-spf-record-unauthorized-include-detection.json`](whisper-security-spf-record-unauthorized-include-detection.json) |
| Whisper Security - Tor Exit Node Communication | Medium | every hour | [`whisper-security-tor-exit-node-communication.json`](whisper-security-tor-exit-node-communication.json) |

## Good to know

- **Whisper Security - ASN Reputation Degradation**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
