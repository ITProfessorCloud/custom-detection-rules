# Dynatrace: check these first

These rules converted, but each has something to check in your tenant before you switch it on.

## Dynatrace - Problem detection

`dynatrace-problem-detection.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Dynatrace/Analytic%20Rules/Dynatrace_ProblemDetection.yaml)

- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.

## Dynatrace Application Security - Non-critical runtime vulnerability detection

`dynatrace-application-security-non-critical-runtime-vulnerabilit.json` · [original rule](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/Dynatrace/Analytic%20Rules/DynatraceApplicationSecurity_NonCriticalVulnerabilityDetection.yaml)

- No user, device, mailbox or other entity is mapped, so the alerts won’t be linked to anything: they won’t group with related alerts into incidents and can’t trigger automated actions. Defender still creates the rule. Pick a column under “Who the alert is about” below if the query has one.
