# GitHub

13 rules, ready for Defender. 1 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#github).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/GitHub/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| GitHub - A payment method was removed | Medium | every day | [`github-a-payment-method-was-removed.json`](github-a-payment-method-was-removed.json) |
| GitHub - Oauth application - a client secret was removed | Medium | every day | [`github-oauth-application-a-client-secret-was-removed.json`](github-oauth-application-a-client-secret-was-removed.json) |
| GitHub - pull request was created | Medium | every day | [`github-pull-request-was-created.json`](github-pull-request-was-created.json) |
| GitHub - pull request was merged | Medium | every day | [`github-pull-request-was-merged.json`](github-pull-request-was-merged.json) |
| GitHub - Repository was created | Medium | every day | [`github-repository-was-created.json`](github-repository-was-created.json) |
| GitHub - Repository was destroyed | Medium | every day | [`github-repository-was-destroyed.json`](github-repository-was-destroyed.json) |
| GitHub - User visibility Was changed | Medium | every day | [`github-user-visibility-was-changed.json`](github-user-visibility-was-changed.json) |
| GitHub - User was added to the organization | Medium | every day | [`github-user-was-added-to-the-organization.json`](github-user-was-added-to-the-organization.json) |
| GitHub - User was blocked | Medium | every day | [`github-user-was-blocked.json`](github-user-was-blocked.json) |
| GitHub - User was invited to the repository | Medium | every day | [`github-user-was-invited-to-the-repository.json`](github-user-was-invited-to-the-repository.json) |
| GitHub Security Vulnerability in Repository | Informational | every hour | [`github-security-vulnerability-in-repository.json`](github-security-vulnerability-in-repository.json) |
| GitHub Two Factor Auth Disable | Medium | every day | [`github-two-factor-auth-disable.json`](github-two-factor-auth-disable.json) |
| NRT GitHub Two Factor Auth Disable | Medium | every 5 minutes | [`nrt-github-two-factor-auth-disable.json`](nrt-github-two-factor-auth-disable.json) |

## Good to know

- **NRT GitHub Two Factor Auth Disable**: It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
