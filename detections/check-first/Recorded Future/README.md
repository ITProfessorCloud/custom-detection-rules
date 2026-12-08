# Recorded Future: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Recorded Future Alerts Incident Creation

`recorded-future-alerts-incident-creation.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Recorded%20Future/Analytic%20Rules/IncidentCreation/RecordedFutureAlerts.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because RecordedFutureClassicAlerts_V2_CL can’t run continuously, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.
- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.

## Recorded Future Playbook Alerts Incident Creation

`recorded-future-playbook-alerts-incident-creation.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Recorded%20Future/Analytic%20Rules/IncidentCreation/RecordedFuturePlaybookAlerts.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because RecordedFuturePlaybookAlerts_V2_CL can’t run continuously, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.
- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.

## Recorded Future Sandbox - Malicious Email Attachment

`recorded-future-sandbox-malicious-email-attachment.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Recorded%20Future/Analytic%20Rules/IncidentCreation/RecordedFutureSandboxEmailAttachment.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because RecordedFutureSandboxResults_V2_CL can’t run continuously, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.

## Recorded Future Sandbox - Malicious File in Storage Account

`recorded-future-sandbox-malicious-file-in-storage-account.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Recorded%20Future/Analytic%20Rules/IncidentCreation/RecordedFutureSandboxStorageAccount.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because RecordedFutureSandboxResults_V2_CL can’t run continuously, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.

## RecordedFuture Threat Hunting Hash All Actors

`recordedfuture-threat-hunting-hash-all-actors.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Recorded%20Future/Analytic%20Rules/ThreatHunting/RecordedFutureThreatHuntingHashAllActors.yaml)

- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.
