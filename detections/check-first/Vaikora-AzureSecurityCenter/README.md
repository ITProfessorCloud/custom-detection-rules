# Vaikora-AzureSecurityCenter: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Vaikora - Behavioral anomaly detected

`vaikora-behavioral-anomaly-detected.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Vaikora-AzureSecurityCenter/Analytic%20Rules/Vaikora%20-%20Anomaly%20Detection.yaml)

- The rule uses agent_id_s (the alert title or description), action_type_s (the alert title or description), anomaly_score_d (the alert title or description), but the query’s final results don’t have those columns. The test script will fail it, and Defender can’t fill them in. Add them to the last project or summarize, or change the mapping.

## Vaikora - High severity AI agent action

`vaikora-high-severity-ai-agent-action.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Vaikora-AzureSecurityCenter/Analytic%20Rules/Vaikora%20-%20High%20Severity%20Security%20Alerts.yaml)

- The rule uses severity_s (the alert title or description), action_type_s (the alert title or description), agent_id_s (the alert title or description), but the query’s final results don’t have those columns. The test script will fail it, and Defender can’t fill them in. Add them to the last project or summarize, or change the mapping.
