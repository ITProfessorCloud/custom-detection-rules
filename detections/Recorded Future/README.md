# Recorded Future

8 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Recorded%20Future/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Recorded Future Alerts Incident Creation | Medium | every 5 minutes | [`recorded-future-alerts-incident-creation.json`](recorded-future-alerts-incident-creation.json) |
| Recorded Future Playbook Alerts Incident Creation | Medium | every 5 minutes | [`recorded-future-playbook-alerts-incident-creation.json`](recorded-future-playbook-alerts-incident-creation.json) |
| Recorded Future Sandbox - Malicious Email Attachment | High | every 5 minutes | [`recorded-future-sandbox-malicious-email-attachment.json`](recorded-future-sandbox-malicious-email-attachment.json) |
| Recorded Future Sandbox - Malicious File in Storage Account | Medium | every 5 minutes | [`recorded-future-sandbox-malicious-file-in-storage-account.json`](recorded-future-sandbox-malicious-file-in-storage-account.json) |
| RecordedFuture Threat Hunting Domain All Actors | Medium | every 15 minutes | [`recordedfuture-threat-hunting-domain-all-actors.json`](recordedfuture-threat-hunting-domain-all-actors.json) |
| RecordedFuture Threat Hunting Hash All Actors | Medium | every 15 minutes | [`recordedfuture-threat-hunting-hash-all-actors.json`](recordedfuture-threat-hunting-hash-all-actors.json) |
| RecordedFuture Threat Hunting IP All Actors | Medium | every 15 minutes | [`recordedfuture-threat-hunting-ip-all-actors.json`](recordedfuture-threat-hunting-ip-all-actors.json) |
| RecordedFuture Threat Hunting Url All Actors | Medium | every 15 minutes | [`recordedfuture-threat-hunting-url-all-actors.json`](recordedfuture-threat-hunting-url-all-actors.json) |

## Good to know

- **Recorded Future Alerts Incident Creation**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire. It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
- **Recorded Future Playbook Alerts Incident Creation**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire. It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
- **Recorded Future Sandbox - Malicious Email Attachment**: It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
- **Recorded Future Sandbox - Malicious File in Storage Account**: It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
- **RecordedFuture Threat Hunting Hash All Actors**: There’s no user, device or IP in the results to point at, so its alerts won’t group with others into incidents. They still fire.
