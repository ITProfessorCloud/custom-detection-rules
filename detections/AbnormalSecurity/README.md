# AbnormalSecurity

4 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/AbnormalSecurity/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Abnormal Security - Account Takeover case opened | High | every hour | [`abnormal-security-account-takeover-case-opened.json`](abnormal-security-account-takeover-case-opened.json) |
| Abnormal Security - High-risk email attack detected | High | every hour | [`abnormal-security-high-risk-email-attack-detected.json`](abnormal-security-high-risk-email-attack-detected.json) |
| Abnormal Security - User-reported email judged malicious | Medium | every hour | [`abnormal-security-user-reported-email-judged-malicious.json`](abnormal-security-user-reported-email-judged-malicious.json) |
| Abnormal Security - Vendor compromise case detected | Medium | every hour | [`abnormal-security-vendor-compromise-case-detected.json`](abnormal-security-vendor-compromise-case-detected.json) |
