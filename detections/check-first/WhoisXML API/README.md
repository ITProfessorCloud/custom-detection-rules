# WhoisXML API: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## WhoisXML API - Connection to threat intelligence domain from endpoint or proxy

`whoisxml-api-connection-to-threat-intelligence-domain-from-endpo.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/WhoisXML%20API/Analytic%20Rules/WhoisXMLThreatDomainConnection.yaml)

- It uses a Sentinel watchlist. The test run tells you if Defender can read it.
- The rule looks at 14 days of data. With Defender tables, a rule only gets that much history if it runs every 24 hours, so it will. Alerts can come up to 1 day later than in Sentinel.
- The final results drop TimeGenerated. The converter added “| extend TimeGenerated = todatetime(EndTime)” at the end, because EndTime is the only time column left. Check that’s the time you want each alert to show; if not, change it in the query below.
- Defender wants ReportId and DeviceId in the results to link each alert to its event and device. The converter couldn’t add them without changing what the query finds, so add them to the last summarize or project yourself. Without them, the alert is less precise.

## WhoisXML API - Lookalike of your brand resolved by internal host

`whoisxml-api-lookalike-of-your-brand-resolved-by-internal-host.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/WhoisXML%20API/Analytic%20Rules/WhoisXMLBrandTyposquatResolved.yaml)

- It uses a Sentinel watchlist. The test run tells you if Defender can read it.

## WhoisXML API - Newly registered domain linked in delivered email

`whoisxml-api-newly-registered-domain-linked-in-delivered-email.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/WhoisXML%20API/Analytic%20Rules/WhoisXMLNRDLinkInDeliveredEmail.yaml)

- It uses a Sentinel watchlist. The test run tells you if Defender can read it.
- The rule looks at 14 days of data. With Defender tables, a rule only gets that much history if it runs every 24 hours, so it will. Alerts can come up to 1 day later than in Sentinel.
- Defender wants ReportId in the results to link each alert to its event. The converter couldn’t add it without changing what the query finds, so add it to the last summarize or project yourself. Without it, the alert is less precise.

## WhoisXML API - Newly registered domain resolved by internal host

`whoisxml-api-newly-registered-domain-resolved-by-internal-host.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/WhoisXML%20API/Analytic%20Rules/WhoisXMLNRDResolvedInDns.yaml)

- It uses a Sentinel watchlist. The test run tells you if Defender can read it.

## WhoisXML API - Threat intelligence domain resolved by internal host

`whoisxml-api-threat-intelligence-domain-resolved-by-internal-hos.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/WhoisXML%20API/Analytic%20Rules/WhoisXMLThreatDomainResolvedInDns.yaml)

- It uses a Sentinel watchlist. The test run tells you if Defender can read it.

## WhoisXML API - User clicked link to newly registered domain

`whoisxml-api-user-clicked-link-to-newly-registered-domain.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/WhoisXML%20API/Analytic%20Rules/WhoisXMLNRDLinkClicked.yaml)

- It uses a Sentinel watchlist. The test run tells you if Defender can read it.
- The rule looks at 14 days of data. With Defender tables, a rule only gets that much history if it runs every 24 hours, so it will. Alerts can come up to 1 day later than in Sentinel.
- Defender wants ReportId in the results to link each alert to its event. The converter couldn’t add it without changing what the query finds, so add it to the last summarize or project yourself. Without it, the alert is less precise.
