# Infoblox: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Infoblox - IQ for TD Detected Insights - API Source

`infoblox-iq-for-td-detected-insights-api-source.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Infoblox/Analytic%20Rules/Infoblox-SOCInsight-Detected-APISource.yaml)

- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.
