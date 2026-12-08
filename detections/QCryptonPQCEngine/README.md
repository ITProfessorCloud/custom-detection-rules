# QCryptonPQCEngine

6 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/QCryptonPQCEngine/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| High percentage of classical-only clients on PQC Engine | Informational | every day | [`high-percentage-of-classical-only-clients-on-pqc-engine.json`](high-percentage-of-classical-only-clients-on-pqc-engine.json) |
| KEM operation failure spike on PQC Engine | Medium | every hour | [`kem-operation-failure-spike-on-pqc-engine.json`](kem-operation-failure-spike-on-pqc-engine.json) |
| PQC downgrade on engine -- client offered hybrid but classical negotiated | High | every hour | [`pqc-downgrade-on-engine-client-offered-hybrid-but-classical-nego.json`](pqc-downgrade-on-engine-client-offered-hybrid-but-classical-nego.json) |
| PQC Engine policy blocked a TLS handshake | High | every hour | [`pqc-engine-policy-blocked-a-tls-handshake.json`](pqc-engine-policy-blocked-a-tls-handshake.json) |
| PQC Engine policy upgraded cipher selection | Informational | every day | [`pqc-engine-policy-upgraded-cipher-selection.json`](pqc-engine-policy-upgraded-cipher-selection.json) |
| Vulnerable classical algorithm detected in TLS negotiation | High | every hour | [`vulnerable-classical-algorithm-detected-in-tls-negotiation.json`](vulnerable-classical-algorithm-detected-in-tls-negotiation.json) |
