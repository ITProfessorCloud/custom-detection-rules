# PingFederate

11 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/PingFederate/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Ping Federate - Abnormal password reset attempts | High | every day | [`ping-federate-abnormal-password-reset-attempts.json`](ping-federate-abnormal-password-reset-attempts.json) |
| Ping Federate - Abnormal password resets for user | High | every day | [`ping-federate-abnormal-password-resets-for-user.json`](ping-federate-abnormal-password-resets-for-user.json) |
| Ping Federate - Authentication from new IP. | Low | every hour | [`ping-federate-authentication-from-new-ip.json`](ping-federate-authentication-from-new-ip.json) |
| Ping Federate - Forbidden country | High | every hour | [`ping-federate-forbidden-country.json`](ping-federate-forbidden-country.json) |
| Ping Federate - New user SSO success login | Low | every hour | [`ping-federate-new-user-sso-success-login.json`](ping-federate-new-user-sso-success-login.json) |
| Ping Federate - OAuth old version | Medium | every day | [`ping-federate-oauth-old-version.json`](ping-federate-oauth-old-version.json) |
| Ping Federate - Password reset request from unexpected source IP address.. | Medium | every hour | [`ping-federate-password-reset-request-from-unexpected-source-ip-a.json`](ping-federate-password-reset-request-from-unexpected-source-ip-a.json) |
| Ping Federate - SAML old version | Medium | every day | [`ping-federate-saml-old-version.json`](ping-federate-saml-old-version.json) |
| Ping Federate - Unexpected authentication URL. | Medium | every hour | [`ping-federate-unexpected-authentication-url.json`](ping-federate-unexpected-authentication-url.json) |
| Ping Federate - Unexpected country for user | Medium | every hour | [`ping-federate-unexpected-country-for-user.json`](ping-federate-unexpected-country-for-user.json) |
| Ping Federate - Unusual mail domain. | Medium | every hour | [`ping-federate-unusual-mail-domain.json`](ping-federate-unusual-mail-domain.json) |
