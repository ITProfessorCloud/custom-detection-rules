# SAP ETD Cloud

4 rules, ready for Defender. 2 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#sap-etd-cloud).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/SAP%20ETD%20Cloud/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| SAP ETD - No new data received | High | every hour | [`sap-etd-no-new-data-received.json`](sap-etd-no-new-data-received.json) |
| SAP ETD - SAP system stopped reporting data | High | every hour | [`sap-etd-sap-system-stopped-reporting-data.json`](sap-etd-sap-system-stopped-reporting-data.json) |
| SAP ETD - Synch alerts | Medium | every hour | [`sap-etd-synch-alerts.json`](sap-etd-synch-alerts.json) |
| SAP ETD - Synch investigations | High | every hour | [`sap-etd-synch-investigations.json`](sap-etd-synch-investigations.json) |
