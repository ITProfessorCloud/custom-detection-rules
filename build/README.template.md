<p align="center"><img src="assets/banner.gif" alt="Profo the owl riding a machine that turns Sentinel analytics rules into Defender custom detection rules" width="100%"></p>

# Custom detection rules

Every analytics rule in Microsoft's Content Hub, rewritten as a Defender XDR custom detection rule. Rebuilt every Monday, whether anyone asked or not.

> **Not a Microsoft project.** The original rules are Microsoft's, under the MIT licence (see [NOTICE](NOTICE)). The conversions are ours, and so is the advice to test them before you trust them.

**Last rebuilt {{updated}}** from Azure-Sentinel {{commit}}.

| | Rules | Where |
|---|--:|---|
| Ready to go | {{ready}} | [`detections/`](detections/), one folder per solution |
| Check first | {{check}} | [CHECK-FIRST.md](CHECK-FIRST.md). Each one needs a decision from you |
| Can't be converted | {{manual}} | [HEALTH.md](HEALTH.md) |
| Deprecated by Microsoft | {{deprecated}} | Also [HEALTH.md](HEALTH.md). Switch these off instead |

## "So how do I get them into Defender?"

Find your solution in the table at the bottom and open its folder. There's one line at the top. Paste it into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Microsoft%20Entra%20ID/deploy.ps1' | iex
```

The script signs you in, checks your tenant actually has the data these rules read, and runs every query in Advanced Hunting before it touches anything. Then it asks you two things. Switch the rules on? Create them? Say no to both and you've still tested the lot.

When it's finished, there's a report and an undo script in your Downloads. Just in case.

First time? You'll need the Graph module once:

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
```

You'll also need Security Administrator, or a Defender XDR role with *Security settings > Detection tuning (manage)*.

## "Can't I just use Azure CLI?"

Sadly not. Azure CLI signs in as Microsoft's own app, and nobody gave that app permission to touch custom detections. It gets as far as the door and stops. The Graph module has the key, which is why the script uses it.

## "What's Check first, then?"

Rules that converted fine but need a decision a script can't make for you. Which column is the user. Whether your watchlist exists. That sort of thing.

They're not in `detections/`, because a folder you deploy in one go shouldn't have surprises in it. [CHECK-FIRST.md](CHECK-FIRST.md) lists them, each with a link that opens it in the [rule converter](https://itprofessor.cloud/rule-converter/). Answer its questions and it hands you a script for that one rule. Same tests, same undo.

## "What did the converter actually change?"

Custom detections aren't Sentinel rules with a new hat on. So the converter:

- keeps the event time through `summarize` and `project`, so each alert says when things happened;
- carries the entities, custom details and MITRE techniques across;
- moves Sentinel's alert threshold into the query, because Defender doesn't have one;
- picks a Defender schedule that sees the same data;
- renames the columns Defender spells differently. IdentityInfo, mostly.

[HEALTH.md](HEALTH.md) has the whole list, grouped by kind. Some of it is just the move to Defender. Some of it is the original rule quietly not doing what it says.

One more thing. A new rule checks the last 30 days the moment it's created. If one of them is noisy, you'll know before lunch.

## Already running these in Sentinel?

Then you'll get two alerts for everything, which is one more than anybody needs. Switch the Sentinel rule off once its Defender twin is on. The [rule converter](https://itprofessor.cloud/rule-converter/) can do that for you, and it leaves an undo script behind too.

## Every solution

{{solutions}}

## Found something broken?

Open an issue with the rule's name and what happened. If the original rule is the culprit, the fix belongs in [Azure-Sentinel](https://github.com/Azure/Azure-Sentinel), and this repo picks it up the following Monday.

Made with the free [IT Professor rule converter](https://itprofessor.cloud/rule-converter/).
