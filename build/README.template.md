# Custom detection rules: every Content Hub rule, ready for Defender XDR

Every analytics rule in Microsoft's [Azure-Sentinel](https://github.com/Azure/Azure-Sentinel) repository, converted to a **Microsoft Defender XDR custom detection**, ready to deploy with the Graph API. Rebuilt every Monday from the latest rules.

Converted with the free [IT Professor rule converter](https://itprofessor.cloud/rule-converter/). Use the converter for your own rules, or to change a rule's schedule, entities or severity before you deploy it.

> **This is not a Microsoft project.** The original rules are Microsoft's, under the MIT licence (see [NOTICE](NOTICE)). The conversions are provided as they are. Test every rule in Advanced Hunting before you rely on it.

**Updated {{updated}}** from Azure-Sentinel {{commit}}: {{total}} rules.

| | Rules | Where |
|---|--:|---|
| **Ready** to deploy | {{ready}} | [`detections/ready/`](detections/ready/) |
| **Check first**: converted, with something to confirm in your tenant | {{check}} | [`detections/check-first/`](detections/check-first/), each folder's README says what |
| **Needs a fix**: can't be converted as it is | {{manual}} | [HEALTH.md](HEALTH.md) |
| **Deprecated** by Microsoft: turn these off instead | {{deprecated}} | [HEALTH.md](HEALTH.md) |

[HEALTH.md](HEALTH.md) lists everything the converter had to fix in the original rules, grouped by kind. [CHANGELOG.md](CHANGELOG.md) says what changed each week.

## What the converter changes

Custom detections aren't Sentinel analytics rules with a new name. The converter:

- keeps the event time through `summarize` and `project`, so alerts show when things happened;
- carries the entity mappings, custom details and MITRE ATT&CK techniques across;
- moves Sentinel's alert threshold into the query;
- picks a Defender schedule that sees the same data, and widens the query's own time window if the rule has to run less often;
- maps the columns that are named differently in Defender (IdentityInfo, for example).

Every rule here is created **switched off**, so nothing alerts until you've looked at it. A new rule first runs against the last 30 days, so a noisy one fires straight away when you switch it on.

## Deploy a solution's rules

Pick a folder, test it, then create the rules. The script runs each query in Advanced Hunting first and only creates the rules that pass. It updates a rule in place if one with the same ID already exists, and never deletes anything.

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
./scripts/Deploy-CustomDetections.ps1 -Path "detections/ready/Microsoft Entra ID" -TestOnly   # test only
./scripts/Deploy-CustomDetections.ps1 -Path "detections/ready/Microsoft Entra ID"             # test, then create
```

You need the Security Administrator role, or a Defender XDR (unified RBAC) role with *Security settings > Detection tuning (manage)*. Rules that read Sentinel tables run on the primary workspace connected to the Defender portal.

Already running these rules in Sentinel? Turn each Sentinel rule off once its custom detection is switched on, so you don't get two alerts for the same thing. The [rule converter](https://itprofessor.cloud/rule-converter/) can do that for you and gives you an undo script.

## Rules by solution

{{solutions}}

## Found a problem?

Open an issue with the rule's name and what went wrong. If the original rule is broken, the fix belongs in [Azure-Sentinel](https://github.com/Azure/Azure-Sentinel), and this repository picks it up the following Monday.
