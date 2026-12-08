# Samsung Knox Asset Intelligence

8 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Samsung%20Knox%20Asset%20Intelligence/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Samsung Knox - Application Privilege Escalation or Change Events | High | every 5 minutes | [`samsung-knox-application-privilege-escalation-or-change-events.json`](samsung-knox-application-privilege-escalation-or-change-events.json) |
| Samsung Knox - Mobile Device Boot Compromise Events | High | every 5 minutes | [`samsung-knox-mobile-device-boot-compromise-events.json`](samsung-knox-mobile-device-boot-compromise-events.json) |
| Samsung Knox - Password Lockout Events | High | every 5 minutes | [`samsung-knox-password-lockout-events.json`](samsung-knox-password-lockout-events.json) |
| Samsung Knox - Peripheral Access Detection with Camera Events | High | every 5 minutes | [`samsung-knox-peripheral-access-detection-with-camera-events.json`](samsung-knox-peripheral-access-detection-with-camera-events.json) |
| Samsung Knox - Peripheral Access Detection with Mic Events | High | every 5 minutes | [`samsung-knox-peripheral-access-detection-with-mic-events.json`](samsung-knox-peripheral-access-detection-with-mic-events.json) |
| Samsung Knox - Potential Multistage Attack Detected | High | every day | [`samsung-knox-potential-multistage-attack-detected.json`](samsung-knox-potential-multistage-attack-detected.json) |
| Samsung Knox - Security Log Full Events | High | every 5 minutes | [`samsung-knox-security-log-full-events.json`](samsung-knox-security-log-full-events.json) |
| Samsung Knox - Suspicious URL Accessed Events | High | every 5 minutes | [`samsung-knox-suspicious-url-accessed-events.json`](samsung-knox-suspicious-url-accessed-events.json) |

## Good to know

- **Samsung Knox - Application Privilege Escalation or Change Events**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire. It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
- **Samsung Knox - Mobile Device Boot Compromise Events**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire. It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
- **Samsung Knox - Password Lockout Events**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire. It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
- **Samsung Knox - Peripheral Access  Detection with Camera Events**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire. It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
- **Samsung Knox - Peripheral Access  Detection with Mic Events**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire. It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
- **Samsung Knox - Security Log Full Events**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire. It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
- **Samsung Knox - Suspicious URL Accessed Events**: It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
