# Tailscale (CCF)

24 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Tailscale%20(CCF)/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Tailscale Premium: DERP relay traffic surge | Low | every 15 minutes | [`tailscale-premium-derp-relay-traffic-surge.json`](tailscale-premium-derp-relay-traffic-surge.json) |
| Tailscale Premium: Large outbound transfer over tailnet | Medium | every hour | [`tailscale-premium-large-outbound-transfer-over-tailnet.json`](tailscale-premium-large-outbound-transfer-over-tailnet.json) |
| Tailscale Premium: Mass fan-out from single node | High | every 15 minutes | [`tailscale-premium-mass-fan-out-from-single-node.json`](tailscale-premium-mass-fan-out-from-single-node.json) |
| Tailscale Premium: Network flow beaconing detected | Medium | every hour | [`tailscale-premium-network-flow-beaconing-detected.json`](tailscale-premium-network-flow-beaconing-detected.json) |
| Tailscale Premium: New posture integration added | Medium | every 15 minutes | [`tailscale-premium-new-posture-integration-added.json`](tailscale-premium-new-posture-integration-added.json) |
| Tailscale Premium: Posture integration disabled or removed | High | every 15 minutes | [`tailscale-premium-posture-integration-disabled-or-removed.json`](tailscale-premium-posture-integration-disabled-or-removed.json) |
| Tailscale Premium: Subnet router throughput anomaly | Low | every hour | [`tailscale-premium-subnet-router-throughput-anomaly.json`](tailscale-premium-subnet-router-throughput-anomaly.json) |
| Tailscale Premium: Unexpected exit-node egress | Medium | every hour | [`tailscale-premium-unexpected-exit-node-egress.json`](tailscale-premium-unexpected-exit-node-egress.json) |
| Tailscale: Auth key created | Low | every 15 minutes | [`tailscale-auth-key-created.json`](tailscale-auth-key-created.json) |
| Tailscale: Device key expiring within 7 days | Medium | every 3 hours | [`tailscale-device-key-expiring-within-7-days.json`](tailscale-device-key-expiring-within-7-days.json) |
| Tailscale: Device started advertising subnet routes | Medium | every hour | [`tailscale-device-started-advertising-subnet-routes.json`](tailscale-device-started-advertising-subnet-routes.json) |
| Tailscale: Device Tailscale SSH newly enabled | Medium | every hour | [`tailscale-device-tailscale-ssh-newly-enabled.json`](tailscale-device-tailscale-ssh-newly-enabled.json) |
| Tailscale: DNS nameservers modified | High | every 15 minutes | [`tailscale-dns-nameservers-modified.json`](tailscale-dns-nameservers-modified.json) |
| Tailscale: Exit node advertised or approved | Low | every 30 minutes | [`tailscale-exit-node-advertised-or-approved.json`](tailscale-exit-node-advertised-or-approved.json) |
| Tailscale: External (shared-in) device added | Medium | every hour | [`tailscale-external-shared-in-device-added.json`](tailscale-external-shared-in-device-added.json) |
| Tailscale: MagicDNS disabled | Medium | every 15 minutes | [`tailscale-magicdns-disabled.json`](tailscale-magicdns-disabled.json) |
| Tailscale: Mass credential revocation in short window | High | every hour | [`tailscale-mass-credential-revocation-in-short-window.json`](tailscale-mass-credential-revocation-in-short-window.json) |
| Tailscale: New API access token or OAuth client created | Medium | every 15 minutes | [`tailscale-new-api-access-token-or-oauth-client-created.json`](tailscale-new-api-access-token-or-oauth-client-created.json) |
| Tailscale: OAuth client or API key created with write scopes | High | every 15 minutes | [`tailscale-oauth-client-or-api-key-created-with-write-scopes.json`](tailscale-oauth-client-or-api-key-created-with-write-scopes.json) |
| Tailscale: Policy file (ACL) modified | Medium | every 15 minutes | [`tailscale-policy-file-acl-modified.json`](tailscale-policy-file-acl-modified.json) |
| Tailscale: Split-DNS configuration modified | High | every 15 minutes | [`tailscale-split-dns-configuration-modified.json`](tailscale-split-dns-configuration-modified.json) |
| Tailscale: Tailnet lock validation failed | High | every hour | [`tailscale-tailnet-lock-validation-failed.json`](tailscale-tailnet-lock-validation-failed.json) |
| Tailscale: Unauthorized device connected to control plane | High | every hour | [`tailscale-unauthorized-device-connected-to-control-plane.json`](tailscale-unauthorized-device-connected-to-control-plane.json) |
| Tailscale: User role elevated to admin or owner | High | every hour | [`tailscale-user-role-elevated-to-admin-or-owner.json`](tailscale-user-role-elevated-to-admin-or-owner.json) |
