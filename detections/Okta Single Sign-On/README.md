# Okta Single Sign-On

9 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Okta%20Single%20Sign-On/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Device Registration from Malicious IP | High | every hour | [`device-registration-from-malicious-ip.json`](device-registration-from-malicious-ip.json) |
| Failed Logins from Unknown or Invalid User | Medium | every hour | [`failed-logins-from-unknown-or-invalid-user.json`](failed-logins-from-unknown-or-invalid-user.json) |
| High-Risk Admin Activity | Medium | every hour | [`high-risk-admin-activity.json`](high-risk-admin-activity.json) |
| MFA Fatigue (OKTA) | Medium | every hour | [`mfa-fatigue-okta.json`](mfa-fatigue-okta.json) |
| New Device/Location sign-in along with critical operation | Medium | every hour | [`new-device-location-sign-in-along-with-critical-operation.json`](new-device-location-sign-in-along-with-critical-operation.json) |
| Okta Fast Pass phishing Detection | Medium | every hour | [`okta-fast-pass-phishing-detection.json`](okta-fast-pass-phishing-detection.json) |
| Potential Password Spray Attack | Medium | every hour | [`potential-password-spray-attack.json`](potential-password-spray-attack.json) |
| User Login from Different Countries within 3 hours | High | every 3 hours | [`user-login-from-different-countries-within-3-hours.json`](user-login-from-different-countries-within-3-hours.json) |
| User Session Impersonation(Okta) | Medium | every 3 hours | [`user-session-impersonation-okta.json`](user-session-impersonation-okta.json) |
