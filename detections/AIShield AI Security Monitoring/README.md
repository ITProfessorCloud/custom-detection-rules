# AIShield AI Security Monitoring

38 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/AIShield%20AI%20Security%20Monitoring/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| AIShield - Image classification AI Model Evasion high suspicious vulnerability detection | High | every hour | [`aishield-image-classification-ai-model-evasion-high-suspicious-v.json`](aishield-image-classification-ai-model-evasion-high-suspicious-v.json) |
| AIShield - Image classification AI Model Evasion low suspicious vulnerability detection | High | every hour | [`aishield-image-classification-ai-model-evasion-low-suspicious-vu.json`](aishield-image-classification-ai-model-evasion-low-suspicious-vu.json) |
| AIShield - Image classification AI Model extraction high suspicious vulnerability detection | High | every hour | [`aishield-image-classification-ai-model-extraction-high-suspiciou.json`](aishield-image-classification-ai-model-extraction-high-suspiciou.json) |
| AIShield - Image Segmentation AI Model extraction high suspicious vulnerability detection | High | every hour | [`aishield-image-segmentation-ai-model-extraction-high-suspicious.json`](aishield-image-segmentation-ai-model-extraction-high-suspicious.json) |
| AIShield - Natural language processing AI model extraction high suspicious vulnerability detection | High | every hour | [`aishield-natural-language-processing-ai-model-extraction-high-su.json`](aishield-natural-language-processing-ai-model-extraction-high-su.json) |
| AIShield - Tabular classification AI Model Evasion high suspicious vulnerability detection | High | every hour | [`aishield-tabular-classification-ai-model-evasion-high-suspicious.json`](aishield-tabular-classification-ai-model-evasion-high-suspicious.json) |
| AIShield - Tabular classification AI Model Evasion low suspicious vulnerability detection | Medium | every hour | [`aishield-tabular-classification-ai-model-evasion-low-suspicious.json`](aishield-tabular-classification-ai-model-evasion-low-suspicious.json) |
| AIShield - Tabular classification AI Model extraction high suspicious vulnerability detection | High | every hour | [`aishield-tabular-classification-ai-model-extraction-high-suspici.json`](aishield-tabular-classification-ai-model-extraction-high-suspici.json) |
| AIShield - Timeseries Forecasting AI Model extraction high suspicious vulnerability detection | High | every hour | [`aishield-timeseries-forecasting-ai-model-extraction-high-suspici.json`](aishield-timeseries-forecasting-ai-model-extraction-high-suspici.json) |
| Guardian- Additional check JSON Policy Violation Detection | Informational | every hour | [`guardian-additional-check-json-policy-violation-detection.json`](guardian-additional-check-json-policy-violation-detection.json) |
| Guardian- Ban Topic Policy Violation Detection | Medium | every hour | [`guardian-ban-topic-policy-violation-detection.json`](guardian-ban-topic-policy-violation-detection.json) |
| Guardian- BII Detection Policy Violation Detection | High | every hour | [`guardian-bii-detection-policy-violation-detection.json`](guardian-bii-detection-policy-violation-detection.json) |
| Guardian- Block Competitor Policy Violation Detection | Low | every hour | [`guardian-block-competitor-policy-violation-detection.json`](guardian-block-competitor-policy-violation-detection.json) |
| Guardian- Blocks specific strings of text Policy Violation Detection | Low | every hour | [`guardian-blocks-specific-strings-of-text-policy-violation-detect.json`](guardian-blocks-specific-strings-of-text-policy-violation-detect.json) |
| Guardian- Code Detection Policy Violation Detection | Low | every hour | [`guardian-code-detection-policy-violation-detection.json`](guardian-code-detection-policy-violation-detection.json) |
| Guardian- Content Access Control Allowed List Policy Violation Detection | Low | every hour | [`guardian-content-access-control-allowed-list-policy-violation-de.json`](guardian-content-access-control-allowed-list-policy-violation-de.json) |
| Guardian- Content Access Control Blocked List Policy Violation Detection | Medium | every hour | [`guardian-content-access-control-blocked-list-policy-violation-de.json`](guardian-content-access-control-blocked-list-policy-violation-de.json) |
| Guardian- Content Safety Profanity Policy Violation Detection | Low | every hour | [`guardian-content-safety-profanity-policy-violation-detection.json`](guardian-content-safety-profanity-policy-violation-detection.json) |
| Guardian- Content Safety Toxicity Policy Violation Detection. | Low | every hour | [`guardian-content-safety-toxicity-policy-violation-detection.json`](guardian-content-safety-toxicity-policy-violation-detection.json) |
| Guardian- Gender Bias Policy Violation Detection | Low | every hour | [`guardian-gender-bias-policy-violation-detection.json`](guardian-gender-bias-policy-violation-detection.json) |
| Guardian- Input Output Relevance Policy Violation Detection | Informational | every hour | [`guardian-input-output-relevance-policy-violation-detection.json`](guardian-input-output-relevance-policy-violation-detection.json) |
| Guardian- Input Rate Limiter Policy Violation Detection | Informational | every hour | [`guardian-input-rate-limiter-policy-violation-detection.json`](guardian-input-rate-limiter-policy-violation-detection.json) |
| Guardian- Invisible Text Policy Violation Detection | Low | every hour | [`guardian-invisible-text-policy-violation-detection.json`](guardian-invisible-text-policy-violation-detection.json) |
| Guardian- Language Detection Policy Violation Detection | Informational | every hour | [`guardian-language-detection-policy-violation-detection.json`](guardian-language-detection-policy-violation-detection.json) |
| Guardian- Malicious URL Policy Violation Detection | Medium | every hour | [`guardian-malicious-url-policy-violation-detection.json`](guardian-malicious-url-policy-violation-detection.json) |
| Guardian- No LLM Output Policy Violation Detection | Low | every hour | [`guardian-no-llm-output-policy-violation-detection.json`](guardian-no-llm-output-policy-violation-detection.json) |
| Guardian- Not Safe For Work Policy Violation Detection | Low | every hour | [`guardian-not-safe-for-work-policy-violation-detection.json`](guardian-not-safe-for-work-policy-violation-detection.json) |
| Guardian- Privacy Protection PII Policy Violation Detection | High | every hour | [`guardian-privacy-protection-pii-policy-violation-detection.json`](guardian-privacy-protection-pii-policy-violation-detection.json) |
| Guardian- Racial Bias Policy Violation Detection | Low | every hour | [`guardian-racial-bias-policy-violation-detection.json`](guardian-racial-bias-policy-violation-detection.json) |
| Guardian- Regex Policy Violation Detection | Low | every hour | [`guardian-regex-policy-violation-detection.json`](guardian-regex-policy-violation-detection.json) |
| Guardian- Same Input/Output Language Detection Policy Violation Detection | Informational | every hour | [`guardian-same-input-output-language-detection-policy-violation-d.json`](guardian-same-input-output-language-detection-policy-violation-d.json) |
| Guardian- Secrets Policy Violation Detection | Medium | every hour | [`guardian-secrets-policy-violation-detection.json`](guardian-secrets-policy-violation-detection.json) |
| Guardian- Security Integrity Checks Prompt Injection Policy Violation Detection | High | every hour | [`guardian-security-integrity-checks-prompt-injection-policy-viola.json`](guardian-security-integrity-checks-prompt-injection-policy-viola.json) |
| Guardian- Sentiment Policy Violation Detection | Low | every hour | [`guardian-sentiment-policy-violation-detection.json`](guardian-sentiment-policy-violation-detection.json) |
| Guardian- Special PII Detection Policy Violation Detection | High | every hour | [`guardian-special-pii-detection-policy-violation-detection.json`](guardian-special-pii-detection-policy-violation-detection.json) |
| Guardian- Token Limit Policy Violation Detection | Informational | every hour | [`guardian-token-limit-policy-violation-detection.json`](guardian-token-limit-policy-violation-detection.json) |
| Guardian- URL Detection Policy Violation Detection | Informational | every hour | [`guardian-url-detection-policy-violation-detection.json`](guardian-url-detection-policy-violation-detection.json) |
| Guardian- URL Reachability Policy Violation Detection | Informational | every hour | [`guardian-url-reachability-policy-violation-detection.json`](guardian-url-reachability-policy-violation-detection.json) |
