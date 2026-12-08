# Integration for Atlassian Beacon: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Atlassian Beacon Alert

`atlassian-beacon-alert.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Integration%20for%20Atlassian%20Beacon/Analytic%20Rules/AtlassianBeacon_High.yaml)

- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.
