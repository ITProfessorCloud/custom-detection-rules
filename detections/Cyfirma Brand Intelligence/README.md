# Cyfirma Brand Intelligence

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Cyfirma%20Brand%20Intelligence/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| CYFIRMA - Brand Intelligence - Domain Impersonation High Rule | High | every 5 minutes | [`cyfirma-brand-intelligence-domain-impersonation-high-rule.json`](cyfirma-brand-intelligence-domain-impersonation-high-rule.json) |
| CYFIRMA - Brand Intelligence - Domain Impersonation Medium Rule | Medium | every 5 minutes | [`cyfirma-brand-intelligence-domain-impersonation-medium-rule.json`](cyfirma-brand-intelligence-domain-impersonation-medium-rule.json) |
| CYFIRMA - Brand Intelligence - Executive/People Impersonation High Rule | High | every 5 minutes | [`cyfirma-brand-intelligence-executive-people-impersonation-high-r.json`](cyfirma-brand-intelligence-executive-people-impersonation-high-r.json) |
| CYFIRMA - Brand Intelligence - Executive/People Impersonation Medium Rule | Medium | every 5 minutes | [`cyfirma-brand-intelligence-executive-people-impersonation-medium.json`](cyfirma-brand-intelligence-executive-people-impersonation-medium.json) |
| CYFIRMA - Brand Intelligence - Malicious Mobile App High Rule | High | every 5 minutes | [`cyfirma-brand-intelligence-malicious-mobile-app-high-rule.json`](cyfirma-brand-intelligence-malicious-mobile-app-high-rule.json) |
| CYFIRMA - Brand Intelligence - Malicious Mobile App Medium Rule | Medium | every 5 minutes | [`cyfirma-brand-intelligence-malicious-mobile-app-medium-rule.json`](cyfirma-brand-intelligence-malicious-mobile-app-medium-rule.json) |
| CYFIRMA - Brand Intelligence - Product/Solution High Rule | High | every 5 minutes | [`cyfirma-brand-intelligence-product-solution-high-rule.json`](cyfirma-brand-intelligence-product-solution-high-rule.json) |
| CYFIRMA - Brand Intelligence - Product/Solution Medium Rule | Medium | every 5 minutes | [`cyfirma-brand-intelligence-product-solution-medium-rule.json`](cyfirma-brand-intelligence-product-solution-medium-rule.json) |
| CYFIRMA - Brand Intelligence - Social Media Handle Impersonation Detected High Rule | High | every 5 minutes | [`cyfirma-brand-intelligence-social-media-handle-impersonation-det.json`](cyfirma-brand-intelligence-social-media-handle-impersonation-det.json) |
| CYFIRMA - Brand Intelligence - Social Media Handle Impersonation Detected Medium Rule | Medium | every 5 minutes | [`cyfirma-brand-intelligence-social-media-handle-impersonation-det-2.json`](cyfirma-brand-intelligence-social-media-handle-impersonation-det-2.json) |

## Good to know

- **CYFIRMA - Brand Intelligence - Executive/People Impersonation High Rule**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **CYFIRMA - Brand Intelligence - Executive/People Impersonation Medium Rule**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **CYFIRMA - Brand Intelligence - Malicious Mobile App High Rule**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **CYFIRMA - Brand Intelligence - Malicious Mobile App Medium Rule**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **CYFIRMA - Brand Intelligence - Product/Solution High Rule**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **CYFIRMA - Brand Intelligence - Product/Solution Medium Rule**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **CYFIRMA - Brand Intelligence - Social Media Handle Impersonation Detected High Rule**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **CYFIRMA - Brand Intelligence - Social Media Handle Impersonation Detected Medium Rule**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
