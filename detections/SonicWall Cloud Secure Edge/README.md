# SonicWall Cloud Secure Edge

7 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/SonicWall%20Cloud%20Secure%20Edge/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| SonicWall CSE - Device trust level dropped to AlwaysDeny | Medium | every hour | [`sonicwall-cse-device-trust-level-dropped-to-alwaysdeny.json`](sonicwall-cse-device-trust-level-dropped-to-alwaysdeny.json) |
| SonicWall CSE - Event connector failing to fetch data | High | every 15 minutes | [`sonicwall-cse-event-connector-failing-to-fetch-data.json`](sonicwall-cse-event-connector-failing-to-fetch-data.json) |
| SonicWall CSE - Failed Command Center admin login | Medium | every hour | [`sonicwall-cse-failed-command-center-admin-login.json`](sonicwall-cse-failed-command-center-admin-login.json) |
| SonicWall CSE - Malware download blocked | High | every hour | [`sonicwall-cse-malware-download-blocked.json`](sonicwall-cse-malware-download-blocked.json) |
| SonicWall CSE - No events ingested | Medium | every hour | [`sonicwall-cse-no-events-ingested.json`](sonicwall-cse-no-events-ingested.json) |
| SonicWall CSE - Repeated access denials for one user | Medium | every hour | [`sonicwall-cse-repeated-access-denials-for-one-user.json`](sonicwall-cse-repeated-access-denials-for-one-user.json) |
| SonicWall CSE - Sign-in from a new country for a user | Medium | every hour | [`sonicwall-cse-sign-in-from-a-new-country-for-a-user.json`](sonicwall-cse-sign-in-from-a-new-country-for-a-user.json) |

## Good to know

- **SonicWall CSE - No events ingested**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
