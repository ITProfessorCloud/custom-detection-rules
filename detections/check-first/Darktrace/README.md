# Darktrace: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Darktrace AI Analyst (Legacy)

`darktrace-ai-analyst-legacy.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Darktrace/Analytic%20Rules/CreateIncidentFromAIAnalystIncident.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because darktrace_model_alerts_CL can’t run continuously, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.

## Darktrace Incident Event

`darktrace-incident-event.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Darktrace/Analytic%20Rules/DarktraceIncidentEvent.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because DarktraceIncidents_CL can’t run continuously, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.

## Darktrace Model Alert

`darktrace-model-alert.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Darktrace/Analytic%20Rules/DarktraceModelAlert.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because DarktraceModelAlerts_CL can’t run continuously, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.

## Darktrace Model Breach (Legacy)

`darktrace-model-breach-legacy.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Darktrace/Analytic%20Rules/CreateAlertFromModelBreach.yaml)

- In Sentinel this is a near-real-time rule. Defender can’t run it continuously because darktrace_model_alerts_CL can’t run continuously, so it runs every 5 minutes instead. Alerts can come up to 5 minutes later.
