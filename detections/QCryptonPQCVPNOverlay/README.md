# QCryptonPQCVPNOverlay

5 rules, ready for Defender. 1 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#qcryptonpqcvpnoverlay).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/QCryptonPQCVPNOverlay/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Classical fallback - PQC VPN tunnel established without quantum protection | Medium | every hour | [`classical-fallback-pqc-vpn-tunnel-established-without-quantum-pr.json`](classical-fallback-pqc-vpn-tunnel-established-without-quantum-pr.json) |
| Excessive tunnel rekeying on PQC VPN Overlay | Medium | every hour | [`excessive-tunnel-rekeying-on-pqc-vpn-overlay.json`](excessive-tunnel-rekeying-on-pqc-vpn-overlay.json) |
| New peer connected without PQC - quantum protection not available | Informational | every day | [`new-peer-connected-without-pqc-quantum-protection-not-available.json`](new-peer-connected-without-pqc-quantum-protection-not-available.json) |
| PQC VPN policy blocked a connection | High | every hour | [`pqc-vpn-policy-blocked-a-connection.json`](pqc-vpn-policy-blocked-a-connection.json) |
| PQC VPN tunnel handshake failure | High | every hour | [`pqc-vpn-tunnel-handshake-failure.json`](pqc-vpn-tunnel-handshake-failure.json) |
