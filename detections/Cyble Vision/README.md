# Cyble Vision

49 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Cyble%20Vision/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Cyble Advisory Alerts Advisory | Low | every hour | [`cyble-advisory-alerts-advisory.json`](cyble-advisory-alerts-advisory.json) |
| Cyble IOC - Domain | Medium | every hour | [`cyble-ioc-domain.json`](cyble-ioc-domain.json) |
| Cyble IOC - Email | Medium | every hour | [`cyble-ioc-email.json`](cyble-ioc-email.json) |
| Cyble IOC - File Hash | Medium | every hour | [`cyble-ioc-file-hash.json`](cyble-ioc-file-hash.json) |
| Cyble IOC - IP | Medium | every hour | [`cyble-ioc-ip.json`](cyble-ioc-ip.json) |
| Cyble IOC - URL | Medium | every hour | [`cyble-ioc-url.json`](cyble-ioc-url.json) |
| Cyble Vision Alerts Assets | Low | every hour | [`cyble-vision-alerts-assets.json`](cyble-vision-alerts-assets.json) |
| Cyble Vision Alerts Bitbucket | Low | every 30 minutes | [`cyble-vision-alerts-bitbucket.json`](cyble-vision-alerts-bitbucket.json) |
| Cyble Vision Alerts Cloud Storage | Low | every hour | [`cyble-vision-alerts-cloud-storage.json`](cyble-vision-alerts-cloud-storage.json) |
| Cyble Vision Alerts Compromised Endpoint Cookies | Low | every hour | [`cyble-vision-alerts-compromised-endpoint-cookies.json`](cyble-vision-alerts-compromised-endpoint-cookies.json) |
| Cyble Vision Alerts Compromised Files | Low | every hour | [`cyble-vision-alerts-compromised-files.json`](cyble-vision-alerts-compromised-files.json) |
| Cyble Vision Alerts Cyble Web Applications | Low | every 30 minutes | [`cyble-vision-alerts-cyble-web-applications.json`](cyble-vision-alerts-cyble-web-applications.json) |
| Cyble Vision Alerts Darkweb Data Breaches | Low | every 30 minutes | [`cyble-vision-alerts-darkweb-data-breaches.json`](cyble-vision-alerts-darkweb-data-breaches.json) |
| Cyble Vision Alerts Darkweb Ransomware Leak | Low | every hour | [`cyble-vision-alerts-darkweb-ransomware-leak.json`](cyble-vision-alerts-darkweb-ransomware-leak.json) |
| Cyble Vision Alerts Discord Keyword | Low | every hour | [`cyble-vision-alerts-discord-keyword.json`](cyble-vision-alerts-discord-keyword.json) |
| Cyble Vision Alerts Discovered Subdomain | Low | every hour | [`cyble-vision-alerts-discovered-subdomain.json`](cyble-vision-alerts-discovered-subdomain.json) |
| Cyble Vision Alerts Docker | Low | every hour | [`cyble-vision-alerts-docker.json`](cyble-vision-alerts-docker.json) |
| Cyble Vision Alerts Domain Expiry Alert | Low | every hour | [`cyble-vision-alerts-domain-expiry-alert.json`](cyble-vision-alerts-domain-expiry-alert.json) |
| Cyble Vision Alerts Domain Watchlist | Low | every hour | [`cyble-vision-alerts-domain-watchlist.json`](cyble-vision-alerts-domain-watchlist.json) |
| Cyble Vision Alerts Flash Report | Low | every 30 minutes | [`cyble-vision-alerts-flash-report.json`](cyble-vision-alerts-flash-report.json) |
| Cyble Vision Alerts Github | Low | every 30 minutes | [`cyble-vision-alerts-github.json`](cyble-vision-alerts-github.json) |
| Cyble Vision Alerts Hacktivism | Low | every 30 minutes | [`cyble-vision-alerts-hacktivism.json`](cyble-vision-alerts-hacktivism.json) |
| Cyble Vision Alerts I2P Monitoring | Low | every hour | [`cyble-vision-alerts-i2p-monitoring.json`](cyble-vision-alerts-i2p-monitoring.json) |
| Cyble Vision Alerts IOC'S | Low | every 30 minutes | [`cyble-vision-alerts-ioc-s.json`](cyble-vision-alerts-ioc-s.json) |
| Cyble Vision Alerts IP Risk Score | Low | every hour | [`cyble-vision-alerts-ip-risk-score.json`](cyble-vision-alerts-ip-risk-score.json) |
| Cyble Vision Alerts Leaked Credentials | Low | every 30 minutes | [`cyble-vision-alerts-leaked-credentials.json`](cyble-vision-alerts-leaked-credentials.json) |
| Cyble Vision Alerts Malicious Ads Detected | Low | every 30 minutes | [`cyble-vision-alerts-malicious-ads-detected.json`](cyble-vision-alerts-malicious-ads-detected.json) |
| Cyble Vision Alerts New Vulnerability Detected | Low | every hour | [`cyble-vision-alerts-new-vulnerability-detected.json`](cyble-vision-alerts-new-vulnerability-detected.json) |
| Cyble Vision Alerts News Feed Alert | Low | every hour | [`cyble-vision-alerts-news-feed-alert.json`](cyble-vision-alerts-news-feed-alert.json) |
| Cyble Vision Alerts OSINT Mention Detected | Low | every hour | [`cyble-vision-alerts-osint-mention-detected.json`](cyble-vision-alerts-osint-mention-detected.json) |
| Cyble Vision Alerts OT/ICS Threat Activity Detected | Low | every hour | [`cyble-vision-alerts-ot-ics-threat-activity-detected.json`](cyble-vision-alerts-ot-ics-threat-activity-detected.json) |
| Cyble Vision Alerts Pastebin | Low | every hour | [`cyble-vision-alerts-pastebin.json`](cyble-vision-alerts-pastebin.json) |
| Cyble Vision Alerts Phishing Domain Detected | Low | every hour | [`cyble-vision-alerts-phishing-domain-detected.json`](cyble-vision-alerts-phishing-domain-detected.json) |
| Cyble Vision Alerts Physical Threat Alert | Low | every 30 minutes | [`cyble-vision-alerts-physical-threat-alert.json`](cyble-vision-alerts-physical-threat-alert.json) |
| Cyble Vision Alerts Postman API Exposure Detection | Low | every hour | [`cyble-vision-alerts-postman-api-exposure-detection.json`](cyble-vision-alerts-postman-api-exposure-detection.json) |
| Cyble Vision Alerts Product Vulnerability Detected | Low | every hour | [`cyble-vision-alerts-product-vulnerability-detected.json`](cyble-vision-alerts-product-vulnerability-detected.json) |
| Cyble Vision Alerts Social Media Monitoring | Low | every 30 minutes | [`cyble-vision-alerts-social-media-monitoring.json`](cyble-vision-alerts-social-media-monitoring.json) |
| Cyble Vision Alerts SSL Certificate Expiry | Low | every hour | [`cyble-vision-alerts-ssl-certificate-expiry.json`](cyble-vision-alerts-ssl-certificate-expiry.json) |
| Cyble Vision Alerts Suspicious Domain | Low | every 30 minutes | [`cyble-vision-alerts-suspicious-domain.json`](cyble-vision-alerts-suspicious-domain.json) |
| Cyble Vision Alerts TOR Links | Low | every 30 minutes | [`cyble-vision-alerts-tor-links.json`](cyble-vision-alerts-tor-links.json) |
| Cyble Vision Alerts Vulnerability | Low | every 30 minutes | [`cyble-vision-alerts-vulnerability.json`](cyble-vision-alerts-vulnerability.json) |
| Cyble Vision Alerts Website Defacement Content | Low | every hour | [`cyble-vision-alerts-website-defacement-content.json`](cyble-vision-alerts-website-defacement-content.json) |
| Cyble Vision Alerts Website Defacement Keyword | Low | every hour | [`cyble-vision-alerts-website-defacement-keyword.json`](cyble-vision-alerts-website-defacement-keyword.json) |
| Cyble Vision Alerts Website Defacement URL | Low | every hour | [`cyble-vision-alerts-website-defacement-url.json`](cyble-vision-alerts-website-defacement-url.json) |
| CybleVision Alerts Cyber Crime Forum Alerts | Low | every 30 minutes | [`cyblevision-alerts-cyber-crime-forum-alerts.json`](cyblevision-alerts-cyber-crime-forum-alerts.json) |
| CybleVision Alerts Darkweb Marketplace Alerts | Low | every 30 minutes | [`cyblevision-alerts-darkweb-marketplace-alerts.json`](cyblevision-alerts-darkweb-marketplace-alerts.json) |
| CybleVision Alerts Mobile Apps | Low | every 30 minutes | [`cyblevision-alerts-mobile-apps.json`](cyblevision-alerts-mobile-apps.json) |
| CybleVision Alerts Stealer Logs | Low | every 30 minutes | [`cyblevision-alerts-stealer-logs.json`](cyblevision-alerts-stealer-logs.json) |
| CybleVision Alerts Telegram Mentions | Low | every 30 minutes | [`cyblevision-alerts-telegram-mentions.json`](cyblevision-alerts-telegram-mentions.json) |

## Good to know

- **Cyble Advisory Alerts Advisory**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Cyble IOC - File Hash**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Cyble Vision Alerts Flash Report**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
- **Cyble Vision Alerts New Vulnerability Detected**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
