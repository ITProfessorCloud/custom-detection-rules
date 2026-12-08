# PolySwarm: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## PolySwarm high-confidence hunt hit

`polyswarm-high-confidence-hunt-hit.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/PolySwarm/Analytic%20Rules/PolySwarm_HighConfidenceHuntHit.yaml)

- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.

## PolySwarm malicious file observed

`polyswarm-malicious-file-observed.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/PolySwarm/Analytic%20Rules/PolySwarm_MaliciousFileObserved.yaml)

- The rule looks at 14 days of data. With Defender tables, a rule only gets that much history if it runs every 24 hours, so it will. Alerts can come up to 1 day later than in Sentinel.
- Defender wants ReportId and DeviceId in the results to link each alert to its event and device. The converter couldn’t add them without changing what the query finds, so add them to the last summarize or project yourself. Without them, the alert is less precise.
