# Azure Key Vault

3 rules, ready for Defender. 1 more from this solution are waiting in [Check first](../../CHECK-FIRST.md#azure-key-vault).

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Azure%20Key%20Vault/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| Mass secret retrieval from Azure Key Vault | Low | every day | [`mass-secret-retrieval-from-azure-key-vault.json`](mass-secret-retrieval-from-azure-key-vault.json) |
| NRT Sensitive Azure Key Vault operations | Low | every 5 minutes | [`nrt-sensitive-azure-key-vault-operations.json`](nrt-sensitive-azure-key-vault-operations.json) |
| Sensitive Azure Key Vault operations | Low | every day | [`sensitive-azure-key-vault-operations.json`](sensitive-azure-key-vault-operations.json) |

## Good to know

- **NRT Sensitive Azure Key Vault operations**: It ran in near real time in Sentinel. Defender can’t do that with this query, so it runs every 5 minutes.
