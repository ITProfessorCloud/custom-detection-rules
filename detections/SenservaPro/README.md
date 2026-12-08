# SenservaPro

15 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/SenservaPro/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Azure secure score admin MFA | High | every 3 hours | [`azure-secure-score-admin-mfa.json`](azure-secure-score-admin-mfa.json) |
| Azure secure score block legacy authentication | High | every 3 hours | [`azure-secure-score-block-legacy-authentication.json`](azure-secure-score-block-legacy-authentication.json) |
| Azure secure score MFA registration V2 | Medium | every 3 hours | [`azure-secure-score-mfa-registration-v2.json`](azure-secure-score-mfa-registration-v2.json) |
| Azure secure score one admin | High | every 3 hours | [`azure-secure-score-one-admin.json`](azure-secure-score-one-admin.json) |
| Azure secure score PW age policy new | Medium | every 3 hours | [`azure-secure-score-pw-age-policy-new.json`](azure-secure-score-pw-age-policy-new.json) |
| Azure secure score role overlap | Medium | every 3 hours | [`azure-secure-score-role-overlap.json`](azure-secure-score-role-overlap.json) |
| Azure Secure Score Self Service Password Reset | High | every 3 hours | [`azure-secure-score-self-service-password-reset.json`](azure-secure-score-self-service-password-reset.json) |
| Azure secure score sign in risk policy | Medium | every 3 hours | [`azure-secure-score-sign-in-risk-policy.json`](azure-secure-score-sign-in-risk-policy.json) |
| Azure secure score user risk policy | Medium | every 3 hours | [`azure-secure-score-user-risk-policy.json`](azure-secure-score-user-risk-policy.json) |
| Non-admin guest | Low | every 3 hours | [`non-admin-guest.json`](non-admin-guest.json) |
| SenservaPro AD Applications Not Using Client Credentials | Medium | every 3 hours | [`senservapro-ad-applications-not-using-client-credentials.json`](senservapro-ad-applications-not-using-client-credentials.json) |
| Service principal not using client credentials | High | every 3 hours | [`service-principal-not-using-client-credentials.json`](service-principal-not-using-client-credentials.json) |
| Stale last password change | Low | every 3 hours | [`stale-last-password-change.json`](stale-last-password-change.json) |
| Third party integrated apps | High | every 3 hours | [`third-party-integrated-apps.json`](third-party-integrated-apps.json) |
| UserAccountDisabled | Medium | every 3 hours | [`useraccountdisabled.json`](useraccountdisabled.json) |
