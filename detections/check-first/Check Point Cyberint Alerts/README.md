# Check Point Cyberint Alerts: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Check Point Exposure Management - Alert Ingestion Anomaly

`check-point-exposure-management-alert-ingestion-anomaly.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Check%20Point%20Cyberint%20Alerts/Analytic%20Rules/CPEMAlertIngestionAnomaly.yaml)

- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.

## Check Point Exposure Management - Argos alerts to incidents

`check-point-exposure-management-argos-alerts-to-incidents.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Check%20Point%20Cyberint%20Alerts/Analytic%20Rules/CPEMArgosAlertsToIncidents.yaml)

- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.
