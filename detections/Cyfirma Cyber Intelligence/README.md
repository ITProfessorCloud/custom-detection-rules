# Cyfirma Cyber Intelligence

36 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Cyfirma%20Cyber%20Intelligence/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| CYFIRMA - High severity Command & Control Network Indicators with Block Recommendation Rule | High | every 5 minutes | [`cyfirma-high-severity-command-control-network-indicators-with-bl.json`](cyfirma-high-severity-command-control-network-indicators-with-bl.json) |
| CYFIRMA - High severity Command & Control Network Indicators with Monitor Recommendation Rule | High | every 5 minutes | [`cyfirma-high-severity-command-control-network-indicators-with-mo.json`](cyfirma-high-severity-command-control-network-indicators-with-mo.json) |
| CYFIRMA - High severity File Hash Indicators with Block Action and Malware | High | every 5 minutes | [`cyfirma-high-severity-file-hash-indicators-with-block-action-and.json`](cyfirma-high-severity-file-hash-indicators-with-block-action-and.json) |
| CYFIRMA - High severity File Hash Indicators with Block Action Rule | High | every 5 minutes | [`cyfirma-high-severity-file-hash-indicators-with-block-action-rul.json`](cyfirma-high-severity-file-hash-indicators-with-block-action-rul.json) |
| CYFIRMA - High severity File Hash Indicators with Monitor Action and Malware | High | every 5 minutes | [`cyfirma-high-severity-file-hash-indicators-with-monitor-action-a.json`](cyfirma-high-severity-file-hash-indicators-with-monitor-action-a.json) |
| CYFIRMA - High severity File Hash Indicators with Monitor Action Rule | High | every 5 minutes | [`cyfirma-high-severity-file-hash-indicators-with-monitor-action-r.json`](cyfirma-high-severity-file-hash-indicators-with-monitor-action-r.json) |
| CYFIRMA - High severity Malicious Network Indicators Associated with Malware - Block Recommended Rule | High | every 5 minutes | [`cyfirma-high-severity-malicious-network-indicators-associated-wi.json`](cyfirma-high-severity-malicious-network-indicators-associated-wi.json) |
| CYFIRMA - High severity Malicious Network Indicators Associated with Malware - Monitor Recommended Rule | High | every 5 minutes | [`cyfirma-high-severity-malicious-network-indicators-associated-wi-2.json`](cyfirma-high-severity-malicious-network-indicators-associated-wi-2.json) |
| CYFIRMA - High severity Malicious Network Indicators with Block Action Rule | High | every 5 minutes | [`cyfirma-high-severity-malicious-network-indicators-with-block-ac.json`](cyfirma-high-severity-malicious-network-indicators-with-block-ac.json) |
| CYFIRMA - High severity Malicious Network Indicators with Monitor Action Rule | High | every 5 minutes | [`cyfirma-high-severity-malicious-network-indicators-with-monitor.json`](cyfirma-high-severity-malicious-network-indicators-with-monitor.json) |
| CYFIRMA - High severity Malicious Phishing Network Indicators - Block Recommended Rule | High | every 5 minutes | [`cyfirma-high-severity-malicious-phishing-network-indicators-bloc.json`](cyfirma-high-severity-malicious-phishing-network-indicators-bloc.json) |
| CYFIRMA - High severity Malicious Phishing Network Indicators - Monitor Recommended Rule | High | every 5 minutes | [`cyfirma-high-severity-malicious-phishing-network-indicators-moni.json`](cyfirma-high-severity-malicious-phishing-network-indicators-moni.json) |
| CYFIRMA - High severity TOR Node Network Indicators - Block Recommended Rule | High | every 5 minutes | [`cyfirma-high-severity-tor-node-network-indicators-block-recommen.json`](cyfirma-high-severity-tor-node-network-indicators-block-recommen.json) |
| CYFIRMA - High severity TOR Node Network Indicators - Monitor Recommended Rule | High | every 5 minutes | [`cyfirma-high-severity-tor-node-network-indicators-monitor-recomm.json`](cyfirma-high-severity-tor-node-network-indicators-monitor-recomm.json) |
| CYFIRMA - High severity Trojan File Hash Indicators with Block Action Rule | High | every 5 minutes | [`cyfirma-high-severity-trojan-file-hash-indicators-with-block-act.json`](cyfirma-high-severity-trojan-file-hash-indicators-with-block-act.json) |
| CYFIRMA - High severity Trojan File Hash Indicators with Monitor Action Rule | High | every 5 minutes | [`cyfirma-high-severity-trojan-file-hash-indicators-with-monitor-a.json`](cyfirma-high-severity-trojan-file-hash-indicators-with-monitor-a.json) |
| CYFIRMA - High severity Trojan Network Indicators - Block Recommended Rule | High | every 5 minutes | [`cyfirma-high-severity-trojan-network-indicators-block-recommende.json`](cyfirma-high-severity-trojan-network-indicators-block-recommende.json) |
| CYFIRMA - High severity Trojan Network Indicators - Monitor Recommended Rule | High | every 5 minutes | [`cyfirma-high-severity-trojan-network-indicators-monitor-recommen.json`](cyfirma-high-severity-trojan-network-indicators-monitor-recommen.json) |
| CYFIRMA - Medium severity Command & Control Network Indicators with Block Recommendation Rule | Medium | every 5 minutes | [`cyfirma-medium-severity-command-control-network-indicators-with.json`](cyfirma-medium-severity-command-control-network-indicators-with.json) |
| CYFIRMA - Medium severity Command & Control Network Indicators with Monitor Recommendation Rule | Medium | every 5 minutes | [`cyfirma-medium-severity-command-control-network-indicators-with-2.json`](cyfirma-medium-severity-command-control-network-indicators-with-2.json) |
| CYFIRMA - Medium severity File Hash Indicators with Block Action and Malware | Medium | every 5 minutes | [`cyfirma-medium-severity-file-hash-indicators-with-block-action-a.json`](cyfirma-medium-severity-file-hash-indicators-with-block-action-a.json) |
| CYFIRMA - Medium severity File Hash Indicators with Block Action Rule | Medium | every 5 minutes | [`cyfirma-medium-severity-file-hash-indicators-with-block-action-r.json`](cyfirma-medium-severity-file-hash-indicators-with-block-action-r.json) |
| CYFIRMA - Medium severity File Hash Indicators with Monitor Action and Malware | Medium | every 5 minutes | [`cyfirma-medium-severity-file-hash-indicators-with-monitor-action.json`](cyfirma-medium-severity-file-hash-indicators-with-monitor-action.json) |
| CYFIRMA - Medium severity File Hash Indicators with Monitor Action Rule | Medium | every 5 minutes | [`cyfirma-medium-severity-file-hash-indicators-with-monitor-action-2.json`](cyfirma-medium-severity-file-hash-indicators-with-monitor-action-2.json) |
| CYFIRMA - Medium severity Malicious Network Indicators Associated with Malware - Block Recommended Rule | Medium | every 5 minutes | [`cyfirma-medium-severity-malicious-network-indicators-associated.json`](cyfirma-medium-severity-malicious-network-indicators-associated.json) |
| CYFIRMA - Medium severity Malicious Network Indicators Associated with Malware - Monitor Recommended Rule | Medium | every 5 minutes | [`cyfirma-medium-severity-malicious-network-indicators-associated-2.json`](cyfirma-medium-severity-malicious-network-indicators-associated-2.json) |
| CYFIRMA - Medium severity Malicious Network Indicators with Block Action Rule | Medium | every 5 minutes | [`cyfirma-medium-severity-malicious-network-indicators-with-block.json`](cyfirma-medium-severity-malicious-network-indicators-with-block.json) |
| CYFIRMA - Medium severity Malicious Network Indicators with Monitor Action Rule | Medium | every 5 minutes | [`cyfirma-medium-severity-malicious-network-indicators-with-monito.json`](cyfirma-medium-severity-malicious-network-indicators-with-monito.json) |
| CYFIRMA - Medium severity Malicious Phishing Network Indicators - Block Recommended Rule | Medium | every 5 minutes | [`cyfirma-medium-severity-malicious-phishing-network-indicators-bl.json`](cyfirma-medium-severity-malicious-phishing-network-indicators-bl.json) |
| CYFIRMA - Medium severity Malicious Phishing Network Indicators - Monitor Recommended Rule | Medium | every 5 minutes | [`cyfirma-medium-severity-malicious-phishing-network-indicators-mo.json`](cyfirma-medium-severity-malicious-phishing-network-indicators-mo.json) |
| CYFIRMA - Medium severity TOR Node Network Indicators - Block Recommended Rule | Medium | every 5 minutes | [`cyfirma-medium-severity-tor-node-network-indicators-block-recomm.json`](cyfirma-medium-severity-tor-node-network-indicators-block-recomm.json) |
| CYFIRMA - Medium severity TOR Node Network Indicators - Monitor Recommended Rule | Medium | every 5 minutes | [`cyfirma-medium-severity-tor-node-network-indicators-monitor-reco.json`](cyfirma-medium-severity-tor-node-network-indicators-monitor-reco.json) |
| CYFIRMA - Medium severity Trojan File Hash Indicators with Block Action Rule | Medium | every 5 minutes | [`cyfirma-medium-severity-trojan-file-hash-indicators-with-block-a.json`](cyfirma-medium-severity-trojan-file-hash-indicators-with-block-a.json) |
| CYFIRMA - Medium severity Trojan File Hash Indicators with Monitor Action Rule | Medium | every 5 minutes | [`cyfirma-medium-severity-trojan-file-hash-indicators-with-monitor.json`](cyfirma-medium-severity-trojan-file-hash-indicators-with-monitor.json) |
| CYFIRMA - Medium severity Trojan Network Indicators - Block Recommended Rule | Medium | every 5 minutes | [`cyfirma-medium-severity-trojan-network-indicators-block-recommen.json`](cyfirma-medium-severity-trojan-network-indicators-block-recommen.json) |
| CYFIRMA - Medium severity Trojan Network Indicators - Monitor Recommended Rule | Medium | every 5 minutes | [`cyfirma-medium-severity-trojan-network-indicators-monitor-recomm.json`](cyfirma-medium-severity-trojan-network-indicators-monitor-recomm.json) |
