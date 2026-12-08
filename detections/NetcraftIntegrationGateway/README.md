# NetcraftIntegrationGateway

16 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/NetcraftIntegrationGateway/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Netcraft Advert - High risk result | High | every 15 minutes | [`netcraft-advert-high-risk-result.json`](netcraft-advert-high-risk-result.json) |
| Netcraft Advert - Pending client input | Medium | every 15 minutes | [`netcraft-advert-pending-client-input.json`](netcraft-advert-pending-client-input.json) |
| Netcraft App - High risk result | High | every 15 minutes | [`netcraft-app-high-risk-result.json`](netcraft-app-high-risk-result.json) |
| Netcraft App - Pending client input | Medium | every 15 minutes | [`netcraft-app-pending-client-input.json`](netcraft-app-pending-client-input.json) |
| Netcraft DDW Intelligence - High priority match | High | every 15 minutes | [`netcraft-ddw-intelligence-high-priority-match.json`](netcraft-ddw-intelligence-high-priority-match.json) |
| Netcraft DDW Intelligence - Takedown eligible match | Medium | every 15 minutes | [`netcraft-ddw-intelligence-takedown-eligible-match.json`](netcraft-ddw-intelligence-takedown-eligible-match.json) |
| Netcraft DDW Intelligence - Unacknowledged high priority | High | every 15 minutes | [`netcraft-ddw-intelligence-unacknowledged-high-priority.json`](netcraft-ddw-intelligence-unacknowledged-high-priority.json) |
| Netcraft Domain Detection - High risk result | High | every 15 minutes | [`netcraft-domain-detection-high-risk-result.json`](netcraft-domain-detection-high-risk-result.json) |
| Netcraft Domain Detection - Newly registered high risk | High | every 15 minutes | [`netcraft-domain-detection-newly-registered-high-risk.json`](netcraft-domain-detection-newly-registered-high-risk.json) |
| Netcraft Domain Detection - Preemptive disruption | Medium | every 15 minutes | [`netcraft-domain-detection-preemptive-disruption.json`](netcraft-domain-detection-preemptive-disruption.json) |
| Netcraft Social - High risk result | High | every 15 minutes | [`netcraft-social-high-risk-result.json`](netcraft-social-high-risk-result.json) |
| Netcraft Social - Pending client input | Medium | every 15 minutes | [`netcraft-social-pending-client-input.json`](netcraft-social-pending-client-input.json) |
| Netcraft Takedown - Important note changed | Medium | every 15 minutes | [`netcraft-takedown-important-note-changed.json`](netcraft-takedown-important-note-changed.json) |
| Netcraft Takedown - New takedown | High | every 15 minutes | [`netcraft-takedown-new-takedown.json`](netcraft-takedown-new-takedown.json) |
| Netcraft Takedown - Resolved | Informational | every 15 minutes | [`netcraft-takedown-resolved.json`](netcraft-takedown-resolved.json) |
| Netcraft Takedown - Waiting for customer | High | every 15 minutes | [`netcraft-takedown-waiting-for-customer.json`](netcraft-takedown-waiting-for-customer.json) |

## Good to know

- **Netcraft Takedown - Important note changed**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
