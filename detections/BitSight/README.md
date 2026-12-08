# BitSight

6 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/BitSight/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| BitSight - compromised systems detected | Medium | every day | [`bitsight-compromised-systems-detected.json`](bitsight-compromised-systems-detected.json) |
| BitSight - diligence risk category detected | Medium | every day | [`bitsight-diligence-risk-category-detected.json`](bitsight-diligence-risk-category-detected.json) |
| BitSight - drop in company ratings | High | every day | [`bitsight-drop-in-company-ratings.json`](bitsight-drop-in-company-ratings.json) |
| BitSight - drop in the headline rating | High | every day | [`bitsight-drop-in-the-headline-rating.json`](bitsight-drop-in-the-headline-rating.json) |
| BitSight - new alert found | High | every day | [`bitsight-new-alert-found.json`](bitsight-new-alert-found.json) |
| BitSight - new breach found | Medium | every day | [`bitsight-new-breach-found.json`](bitsight-new-breach-found.json) |

## Good to know

- **BitSight - compromised systems detected**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **BitSight - diligence risk category detected**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **BitSight - drop in company ratings**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **BitSight - drop in the headline rating**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
