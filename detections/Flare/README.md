# Flare

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Flare/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Flare chat results | Medium | every hour | [`flare-chat-results.json`](flare-chat-results.json) |
| Flare cloud bucket results | Medium | every hour | [`flare-cloud-bucket-results.json`](flare-cloud-bucket-results.json) |
| Flare google dork results | Medium | every hour | [`flare-google-dork-results.json`](flare-google-dork-results.json) |
| Flare host results | Medium | every hour | [`flare-host-results.json`](flare-host-results.json) |
| Flare infected device results | Medium | every hour | [`flare-infected-device-results.json`](flare-infected-device-results.json) |
| Flare leaked credentials results | Medium | every hour | [`flare-leaked-credentials-results.json`](flare-leaked-credentials-results.json) |
| Flare lookalike domain results | Medium | every hour | [`flare-lookalike-domain-results.json`](flare-lookalike-domain-results.json) |
| Flare marketplace results | Medium | every hour | [`flare-marketplace-results.json`](flare-marketplace-results.json) |
| Flare paste results | Medium | every hour | [`flare-paste-results.json`](flare-paste-results.json) |
| Flare source code results | Medium | every hour | [`flare-source-code-results.json`](flare-source-code-results.json) |

## Good to know

- **Flare chat results**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Flare cloud bucket results**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Flare google dork results**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Flare host results**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Flare infected device results**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Flare leaked credentials results**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Flare lookalike domain results**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Flare marketplace results**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Flare paste results**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Flare source code results**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
