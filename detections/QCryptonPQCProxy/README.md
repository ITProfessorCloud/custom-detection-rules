# QCryptonPQCProxy

6 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/QCryptonPQCProxy/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| High percentage of clients connecting without PQC support | Informational | every day | [`high-percentage-of-clients-connecting-without-pqc-support.json`](high-percentage-of-clients-connecting-without-pqc-support.json) |
| PQC downgrade detected - client offered hybrid but classical was negotiated | High | every hour | [`pqc-downgrade-detected-client-offered-hybrid-but-classical-was-n.json`](pqc-downgrade-detected-client-offered-hybrid-but-classical-was-n.json) |
| PQC Proxy certificate expiring within 30 days | Medium | every day | [`pqc-proxy-certificate-expiring-within-30-days.json`](pqc-proxy-certificate-expiring-within-30-days.json) |
| PQC Proxy certificate expiring within 7 days - immediate renewal required | High | every 6 hours | [`pqc-proxy-certificate-expiring-within-7-days-immediate-renewal-r.json`](pqc-proxy-certificate-expiring-within-7-days-immediate-renewal-r.json) |
| TLS handshake failure spike on PQC Proxy | Medium | every hour | [`tls-handshake-failure-spike-on-pqc-proxy.json`](tls-handshake-failure-spike-on-pqc-proxy.json) |
| Upstream backend connection failures on PQC Proxy | Medium | every hour | [`upstream-backend-connection-failures-on-pqc-proxy.json`](upstream-backend-connection-failures-on-pqc-proxy.json) |
