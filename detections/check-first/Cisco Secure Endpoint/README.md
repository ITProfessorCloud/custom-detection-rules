# Cisco Secure Endpoint: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Cisco SE - Malware outbreak

`cisco-se-malware-outbreak.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Cisco%20Secure%20Endpoint/Analytic%20Rules/CiscoSEMalwareOutbreak.yaml)

- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.

## Cisco SE High Events Last Hour

`cisco-se-high-events-last-hour.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Cisco%20Secure%20Endpoint/Analytic%20Rules/CiscoEndpointHighAlert.yaml)

- The rule uses NetworkAddresses_ip (who the alert is about), but the query’s final results don’t have that column. The test script will fail it, and Defender can’t fill it in. Add it to the last project or summarize, or change the mapping.
