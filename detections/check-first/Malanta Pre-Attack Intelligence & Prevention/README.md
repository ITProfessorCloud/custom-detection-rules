# Malanta Pre-Attack Intelligence & Prevention: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Malanta - Defender for Endpoint connection with Malanta infrastructure

`malanta-defender-for-endpoint-connection-with-malanta-infrastruc.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Malanta%20Pre-Attack%20Intelligence%20%26%20Prevention/Analytic%20Rules/MalantaDefenderEndpointConnection.yaml)

- It uses a Sentinel watchlist. The test run tells you if Defender can read it.
- The rule looks at 14 days of data. With Defender tables, a rule only gets that much history if it runs every 24 hours, so it will. Alerts can come up to 1 day later than in Sentinel.

## Malanta - DNS query for an active Malanta domain

`malanta-dns-query-for-an-active-malanta-domain.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Malanta%20Pre-Attack%20Intelligence%20%26%20Prevention/Analytic%20Rules/MalantaDnsQueryForActiveDomain.yaml)

- It uses a Sentinel watchlist. The test run tells you if Defender can read it.

## Malanta - Email containing a Malanta domain or URL

`malanta-email-containing-a-malanta-domain-or-url.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Malanta%20Pre-Attack%20Intelligence%20%26%20Prevention/Analytic%20Rules/MalantaEmailWithFlaggedDomain.yaml)

- It uses a Sentinel watchlist. The test run tells you if Defender can read it.
- The rule looks at 14 days of data. With Defender tables, a rule only gets that much history if it runs every 24 hours, so it will. Alerts can come up to 1 day later than in Sentinel.

## Malanta - Network or web session with Malanta infrastructure

`malanta-network-or-web-session-with-malanta-infrastructure.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Malanta%20Pre-Attack%20Intelligence%20%26%20Prevention/Analytic%20Rules/MalantaSessionToInfrastructure.yaml)

- It uses a Sentinel watchlist. The test run tells you if Defender can read it.

## Malanta - Several domains of one Malanta cluster contacted

`malanta-several-domains-of-one-malanta-cluster-contacted.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Malanta%20Pre-Attack%20Intelligence%20%26%20Prevention/Analytic%20Rules/MalantaClusterMultiDomainContact.yaml)

- It uses a Sentinel watchlist. The test run tells you if Defender can read it.
- The rule looks at 14 days of data. With Defender tables, a rule only gets that much history if it runs every 24 hours, so it will. Alerts can come up to 1 day later than in Sentinel.

## Malanta - Sign-in from a Malanta-flagged IP address

`malanta-sign-in-from-a-malanta-flagged-ip-address.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Malanta%20Pre-Attack%20Intelligence%20%26%20Prevention/Analytic%20Rules/MalantaSignInFromFlaggedIp.yaml)

- It uses a Sentinel watchlist. The test run tells you if Defender can read it.

## Malanta - TAXII connector stopped receiving Malanta data

`malanta-taxii-connector-stopped-receiving-malanta-data.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Malanta%20Pre-Attack%20Intelligence%20%26%20Prevention/Analytic%20Rules/MalantaConnectorHealth.yaml)

- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.
