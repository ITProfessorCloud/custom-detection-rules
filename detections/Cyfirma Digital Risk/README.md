# Cyfirma Digital Risk

14 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Cyfirma%20Digital%20Risk/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| CYFIRMA - Data Breach and Web Monitoring - Dark Web High Rule | High | every 5 minutes | [`cyfirma-data-breach-and-web-monitoring-dark-web-high-rule.json`](cyfirma-data-breach-and-web-monitoring-dark-web-high-rule.json) |
| CYFIRMA - Data Breach and Web Monitoring - Dark Web Medium Rule | Medium | every 5 minutes | [`cyfirma-data-breach-and-web-monitoring-dark-web-medium-rule.json`](cyfirma-data-breach-and-web-monitoring-dark-web-medium-rule.json) |
| CYFIRMA - Data Breach and Web Monitoring - Phishing Campaign Detection Rule | High | every 5 minutes | [`cyfirma-data-breach-and-web-monitoring-phishing-campaign-detecti.json`](cyfirma-data-breach-and-web-monitoring-phishing-campaign-detecti.json) |
| CYFIRMA - Data Breach and Web Monitoring - Phishing Campaign Detection Rule | Medium | every 5 minutes | [`cyfirma-data-breach-and-web-monitoring-phishing-campaign-detecti-2.json`](cyfirma-data-breach-and-web-monitoring-phishing-campaign-detecti-2.json) |
| CYFIRMA - Data Breach and Web Monitoring - Ransomware Exposure Detected Rule | High | every 5 minutes | [`cyfirma-data-breach-and-web-monitoring-ransomware-exposure-detec.json`](cyfirma-data-breach-and-web-monitoring-ransomware-exposure-detec.json) |
| CYFIRMA - Data Breach and Web Monitoring - Ransomware Exposure Detected Rule | Medium | every 5 minutes | [`cyfirma-data-breach-and-web-monitoring-ransomware-exposure-detec-2.json`](cyfirma-data-breach-and-web-monitoring-ransomware-exposure-detec-2.json) |
| CYFIRMA - Social and Public Exposure - Social Media Threats Activity Detected Rule | High | every 5 minutes | [`cyfirma-social-and-public-exposure-social-media-threats-activity.json`](cyfirma-social-and-public-exposure-social-media-threats-activity.json) |
| CYFIRMA - Social and Public Exposure - Social Media Threats Activity Detected Rule | Medium | every 5 minutes | [`cyfirma-social-and-public-exposure-social-media-threats-activity-2.json`](cyfirma-social-and-public-exposure-social-media-threats-activity-2.json) |
| CYFIRMA - Social and Public Exposure - Confidential Files Information Exposure Rule | High | every 5 minutes | [`cyfirma-social-and-public-exposure-confidential-files-informatio.json`](cyfirma-social-and-public-exposure-confidential-files-informatio.json) |
| CYFIRMA - Social and Public Exposure - Confidential Files Information Exposure Rule | Medium | every 5 minutes | [`cyfirma-social-and-public-exposure-confidential-files-informatio-2.json`](cyfirma-social-and-public-exposure-confidential-files-informatio-2.json) |
| CYFIRMA - Social and Public Exposure - Exposure of PII/CII in Public Domain Rule | High | every 5 minutes | [`cyfirma-social-and-public-exposure-exposure-of-pii-cii-in-public.json`](cyfirma-social-and-public-exposure-exposure-of-pii-cii-in-public.json) |
| CYFIRMA - Social and Public Exposure - Exposure of PII/CII in Public Domain Rule | Medium | every 5 minutes | [`cyfirma-social-and-public-exposure-exposure-of-pii-cii-in-public-2.json`](cyfirma-social-and-public-exposure-exposure-of-pii-cii-in-public-2.json) |
| CYFIRMA - Social and Public Exposure - Source Code Exposure on Public Repositories Rule | High | every 5 minutes | [`cyfirma-social-and-public-exposure-source-code-exposure-on-publi.json`](cyfirma-social-and-public-exposure-source-code-exposure-on-publi.json) |
| CYFIRMA - Social and Public Exposure - Source Code Exposure on Public Repositories Rule | Medium | every 5 minutes | [`cyfirma-social-and-public-exposure-source-code-exposure-on-publi-2.json`](cyfirma-social-and-public-exposure-source-code-exposure-on-publi-2.json) |

## Good to know

- **CYFIRMA - Data Breach and Web Monitoring - Dark Web High Rule**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **CYFIRMA - Data Breach and Web Monitoring - Dark Web Medium Rule**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **CYFIRMA - Data Breach and Web Monitoring - Phishing Campaign Detection Rule**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **CYFIRMA - Data Breach and Web Monitoring - Phishing Campaign Detection Rule**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **CYFIRMA - Data Breach and Web Monitoring - Ransomware Exposure Detected Rule**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **CYFIRMA - Data Breach and Web Monitoring - Ransomware Exposure Detected Rule**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **CYFIRMA - Social and Public Exposure -  Social Media Threats  Activity Detected Rule**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **CYFIRMA - Social and Public Exposure -  Social Media Threats  Activity Detected Rule**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **CYFIRMA - Social and Public Exposure - Confidential Files Information Exposure Rule**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **CYFIRMA - Social and Public Exposure - Confidential Files Information Exposure Rule**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **CYFIRMA - Social and Public Exposure - Exposure of PII/CII in Public Domain Rule**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **CYFIRMA - Social and Public Exposure - Exposure of PII/CII in Public Domain Rule**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **CYFIRMA - Social and Public Exposure - Source Code Exposure on Public Repositories Rule**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **CYFIRMA - Social and Public Exposure - Source Code Exposure on Public Repositories Rule**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
