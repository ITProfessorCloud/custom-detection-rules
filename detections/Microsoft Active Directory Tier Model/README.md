# Microsoft Active Directory Tier Model

19 rules, ready for Defender.

## Put them in Defender

Paste this into PowerShell:

```powershell
irm 'https://raw.githubusercontent.com/ITProfessorCloud/custom-detection-rules/main/detections/Microsoft%20Active%20Directory%20Tier%20Model/deploy.ps1' | iex
```

It signs you in, checks you’ve got the data these rules read, and tests every query before it creates a thing. It asks before it switches anything on, too. Afterwards there’s a report and an undo script in your Downloads, in case you change your mind.

First time? Run `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` once beforehand.

## What’s in here

| Rule | Severity | Runs | File |
|---|---|---|---|
| PROD (TM001.1) - GROUP - Added to Group Outside the Object Tier Level | High | every 5 minutes | [`prod-tm001-1-group-added-to-group-outside-the-object-tier-level.json`](prod-tm001-1-group-added-to-group-outside-the-object-tier-level.json) |
| PROD (TM002.1) - OBJECT - Created or Deleted a Tier Level Object | Low | every 30 minutes | [`prod-tm002-1-object-created-or-deleted-a-tier-level-object.json`](prod-tm002-1-object-created-or-deleted-a-tier-level-object.json) |
| PROD (TM003.1) - OBJECT - Moved or Recovered a Tier Level Account | Medium | every 30 minutes | [`prod-tm003-1-object-moved-or-recovered-a-tier-level-account.json`](prod-tm003-1-object-moved-or-recovered-a-tier-level-account.json) |
| PROD (TM004.1) - OBJECT - Enabled, Disabled, Unlocked, or Password Reset of a Tier Level Object | High | every 5 minutes | [`prod-tm004-1-object-enabled-disabled-unlocked-or-password-reset.json`](prod-tm004-1-object-enabled-disabled-unlocked-or-password-reset.json) |
| PROD (TM005.1) - GPO - Linked, Unlinked, or Enforced at Tier Level OU | High | every 5 minutes | [`prod-tm005-1-gpo-linked-unlinked-or-enforced-at-tier-level-ou.json`](prod-tm005-1-gpo-linked-unlinked-or-enforced-at-tier-level-ou.json) |
| PROD (TM006.1) - ACL - Modified at Tier Level OU | High | every 5 minutes | [`prod-tm006-1-acl-modified-at-tier-level-ou.json`](prod-tm006-1-acl-modified-at-tier-level-ou.json) |
| PROD (TM007.1) - OU - Created or Deleted at Tier Level | High | every 5 minutes | [`prod-tm007-1-ou-created-or-deleted-at-tier-level.json`](prod-tm007-1-ou-created-or-deleted-at-tier-level.json) |
| PROD (TM008.1) - GPO - Linked, Unlinked, or Enforced at Root of Domain | High | every 5 minutes | [`prod-tm008-1-gpo-linked-unlinked-or-enforced-at-root-of-domain.json`](prod-tm008-1-gpo-linked-unlinked-or-enforced-at-root-of-domain.json) |
| PROD (TM009.1) - ACL - Modified at Root of the Domain | High | every 5 minutes | [`prod-tm009-1-acl-modified-at-root-of-the-domain.json`](prod-tm009-1-acl-modified-at-root-of-the-domain.json) |
| PROD (TM010.1) - BITLOCKER - Stored Bitlocker Recovery Key to Tier Level Computer Object | Informational | every 3 hours | [`prod-tm010-1-bitlocker-stored-bitlocker-recovery-key-to-tier-lev.json`](prod-tm010-1-bitlocker-stored-bitlocker-recovery-key-to-tier-lev.json) |
| PROD (TM011.1) - LAPS - Tier Level Computer Object LAPS Password Expiration Time Set Manually | Low | every 3 hours | [`prod-tm011-1-laps-tier-level-computer-object-laps-password-expir.json`](prod-tm011-1-laps-tier-level-computer-object-laps-password-expir.json) |
| PROD (TM012.1) - GPO - Enforced Outside of Tier Model | High | every 5 minutes | [`prod-tm012-1-gpo-enforced-outside-of-tier-model.json`](prod-tm012-1-gpo-enforced-outside-of-tier-model.json) |
| PROD (TM013.1) - OU - Block Inheritance was Enabled on an OU | High | every 5 minutes | [`prod-tm013-1-ou-block-inheritance-was-enabled-on-an-ou.json`](prod-tm013-1-ou-block-inheritance-was-enabled-on-an-ou.json) |
| PROD (TM014.1) - GPO - Linked, Unlinked, or Enforced at the AD Site Level | High | every 5 minutes | [`prod-tm014-1-gpo-linked-unlinked-or-enforced-at-the-ad-site-leve.json`](prod-tm014-1-gpo-linked-unlinked-or-enforced-at-the-ad-site-leve.json) |
| PROD (TM015.1) - ACL - Modified at KRBTGT or AdminSDHolder Object Level | High | every 5 minutes | [`prod-tm015-1-acl-modified-at-krbtgt-or-adminsdholder-object-leve.json`](prod-tm015-1-acl-modified-at-krbtgt-or-adminsdholder-object-leve.json) |
| PROD (TM016.1) - GROUP - Added to Well-Known or Tier Model Group | High | every 5 minutes | [`prod-tm016-1-group-added-to-well-known-or-tier-model-group.json`](prod-tm016-1-group-added-to-well-known-or-tier-model-group.json) |
| PROD (TM017.1) - GROUP - Tier 0 Added to Allow RODC Password Replication Group | High | every 5 minutes | [`prod-tm017-1-group-tier-0-added-to-allow-rodc-password-replicati.json`](prod-tm017-1-group-tier-0-added-to-allow-rodc-password-replicati.json) |
| PROD (TM018.1) - DOMAIN - Child Domain promoted within the Forest | High | every hour | [`prod-tm018-1-domain-child-domain-promoted-within-the-forest.json`](prod-tm018-1-domain-child-domain-promoted-within-the-forest.json) |
| PROD (TM019.1) - TRUST - A new AD Trust has been established | High | every hour | [`prod-tm019-1-trust-a-new-ad-trust-has-been-established.json`](prod-tm019-1-trust-a-new-ad-trust-has-been-established.json) |
