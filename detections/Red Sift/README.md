# Red Sift

5 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Red%20Sift/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Red Sift - Email with URL to previously unseen domain | Medium | every hour | [`red-sift-email-with-url-to-previously-unseen-domain.json`](red-sift-email-with-url-to-previously-unseen-domain.json) |
| Red Sift - Login from previously unseen IP address | Medium | every hour | [`red-sift-login-from-previously-unseen-ip-address.json`](red-sift-login-from-previously-unseen-ip-address.json) |
| Red Sift - MFA disabled on account | High | every hour | [`red-sift-mfa-disabled-on-account.json`](red-sift-mfa-disabled-on-account.json) |
| Red Sift - New email with URL from previously unseen sender | Medium | every hour | [`red-sift-new-email-with-url-from-previously-unseen-sender.json`](red-sift-new-email-with-url-from-previously-unseen-sender.json) |
| Red Sift - New email with URL from previously unseen source | Medium | every hour | [`red-sift-new-email-with-url-from-previously-unseen-source.json`](red-sift-new-email-with-url-from-previously-unseen-source.json) |
