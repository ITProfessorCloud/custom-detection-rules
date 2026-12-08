# Azure Web Application Firewall (WAF)

10 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Azure%20Web%20Application%20Firewall%20(WAF)/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| A potentially malicious web request was executed against a web server | Medium | every day | [`a-potentially-malicious-web-request-was-executed-against-a-web-s.json`](a-potentially-malicious-web-request-was-executed-against-a-web-s.json) |
| AFD WAF - Code Injection | High | every 3 hours | [`afd-waf-code-injection.json`](afd-waf-code-injection.json) |
| AFD WAF - Path Traversal Attack | High | every 3 hours | [`afd-waf-path-traversal-attack.json`](afd-waf-path-traversal-attack.json) |
| App Gateway WAF - Scanner Detection | High | every 3 hours | [`app-gateway-waf-scanner-detection.json`](app-gateway-waf-scanner-detection.json) |
| App Gateway WAF - SQLi Detection | High | every 3 hours | [`app-gateway-waf-sqli-detection.json`](app-gateway-waf-sqli-detection.json) |
| App Gateway WAF - XSS Detection | High | every 3 hours | [`app-gateway-waf-xss-detection.json`](app-gateway-waf-xss-detection.json) |
| App GW WAF - Code Injection | High | every 3 hours | [`app-gw-waf-code-injection.json`](app-gw-waf-code-injection.json) |
| App GW WAF - Path Traversal Attack | High | every 3 hours | [`app-gw-waf-path-traversal-attack.json`](app-gw-waf-path-traversal-attack.json) |
| Front Door Premium WAF - SQLi Detection | High | every 3 hours | [`front-door-premium-waf-sqli-detection.json`](front-door-premium-waf-sqli-detection.json) |
| Front Door Premium WAF - XSS Detection | High | every 3 hours | [`front-door-premium-waf-xss-detection.json`](front-door-premium-waf-xss-detection.json) |
