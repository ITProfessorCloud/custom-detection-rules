# Cyfirma Vulnerabilities Intel: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## CYFIRMA - High Severity Asset based Vulnerabilities Rule Alert

`cyfirma-high-severity-asset-based-vulnerabilities-rule-alert.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Cyfirma%20Vulnerabilities%20Intel/Analytic%20Rules/AssetVulnerabilitiesHighSeverityRule.yaml)

- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.

## CYFIRMA - High Severity Attack Surface based Vulnerabilities Rule Alert

`cyfirma-high-severity-attack-surface-based-vulnerabilities-rule.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Cyfirma%20Vulnerabilities%20Intel/Analytic%20Rules/AttackSurfaceVulnerabilitiesHighSeverityRule.yaml)

- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.

## CYFIRMA - Medium Severity Asset based Vulnerabilities Rule Alert

`cyfirma-medium-severity-asset-based-vulnerabilities-rule-alert.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Cyfirma%20Vulnerabilities%20Intel/Analytic%20Rules/AssetVulnerabilitiesMediumSeverityRule.yaml)

- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.

## CYFIRMA - Medium Severity Attack Surface based Vulnerabilities Rule

`cyfirma-medium-severity-attack-surface-based-vulnerabilities-rul.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Cyfirma%20Vulnerabilities%20Intel/Analytic%20Rules/AttackSurfaceVulnerabilitiesMediumSeverityRule.yaml)

- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.
