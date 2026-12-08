# QCryptonPQCScanner

6 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/QCryptonPQCScanner/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| App Service using TLS < 1.3 | Medium | every day | [`app-service-using-tls-1-3.json`](app-service-using-tls-1-3.json) |
| Certificate expiring after 2030 still uses classical signature | High | every day | [`certificate-expiring-after-2030-still-uses-classical-signature.json`](certificate-expiring-after-2030-still-uses-classical-signature.json) |
| New quantum-vulnerable resource appeared | Informational | every day | [`new-quantum-vulnerable-resource-appeared.json`](new-quantum-vulnerable-resource-appeared.json) |
| Public TLS certificate with classical signature on Application Gateway | High | every hour | [`public-tls-certificate-with-classical-signature-on-application-g.json`](public-tls-certificate-with-classical-signature-on-application-g.json) |
| Quantum-vulnerable certificate on Entra app registration | High | every day | [`quantum-vulnerable-certificate-on-entra-app-registration.json`](quantum-vulnerable-certificate-on-entra-app-registration.json) |
| Quantum-vulnerable key detected in Key Vault | Medium | every hour | [`quantum-vulnerable-key-detected-in-key-vault.json`](quantum-vulnerable-key-detected-in-key-vault.json) |
