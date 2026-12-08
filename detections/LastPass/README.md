# LastPass

5 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/LastPass/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Employee account deleted | Medium | every hour | [`employee-account-deleted.json`](employee-account-deleted.json) |
| Failed sign-ins into LastPass due to MFA | Low | every day | [`failed-sign-ins-into-lastpass-due-to-mfa.json`](failed-sign-ins-into-lastpass-due-to-mfa.json) |
| Highly Sensitive Password Accessed | Medium | every hour | [`highly-sensitive-password-accessed.json`](highly-sensitive-password-accessed.json) |
| TI map IP entity to LastPass data | Medium | every hour | [`ti-map-ip-entity-to-lastpass-data.json`](ti-map-ip-entity-to-lastpass-data.json) |
| Unusual Volume of Password Updated or Removed | Low | every day | [`unusual-volume-of-password-updated-or-removed.json`](unusual-volume-of-password-updated-or-removed.json) |

## Good to know

- **Highly Sensitive Password Accessed**: It reads a Sentinel watchlist. No watchlist, and the test fails and skips it.
