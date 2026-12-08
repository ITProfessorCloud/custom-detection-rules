# GitLab

9 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/GitLab/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| GitLab - Abnormal number of repositories deleted | Medium | every hour | [`gitlab-abnormal-number-of-repositories-deleted.json`](gitlab-abnormal-number-of-repositories-deleted.json) |
| GitLab - Brute-force Attempts | Medium | every hour | [`gitlab-brute-force-attempts.json`](gitlab-brute-force-attempts.json) |
| GitLab - External User Added to GitLab | Medium | every hour | [`gitlab-external-user-added-to-gitlab.json`](gitlab-external-user-added-to-gitlab.json) |
| GitLab - Local Auth - No MFA | Medium | every hour | [`gitlab-local-auth-no-mfa.json`](gitlab-local-auth-no-mfa.json) |
| GitLab - Personal Access Tokens creation over time | Medium | every hour | [`gitlab-personal-access-tokens-creation-over-time.json`](gitlab-personal-access-tokens-creation-over-time.json) |
| GitLab - Repository visibility to Public | Medium | every hour | [`gitlab-repository-visibility-to-public.json`](gitlab-repository-visibility-to-public.json) |
| GitLab - SSO - Sign-Ins Burst | Medium | every hour | [`gitlab-sso-sign-ins-burst.json`](gitlab-sso-sign-ins-burst.json) |
| GitLab - TI - Connection from Malicious IP | Medium | every hour | [`gitlab-ti-connection-from-malicious-ip.json`](gitlab-ti-connection-from-malicious-ip.json) |
| GitLab - User Impersonation | Medium | every hour | [`gitlab-user-impersonation.json`](gitlab-user-impersonation.json) |

## Good to know

- **GitLab - Brute-force Attempts**: Its event time comes from `EventTime`.
