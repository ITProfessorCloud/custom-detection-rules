<p align="center"><img src="assets/banner.gif" alt="Profo the owl riding a machine that turns Sentinel analytics rules into Defender custom detection rules" width="100%"></p>

# Custom detection rules

Every analytics rule in Microsoft's Content Hub, rewritten as a Defender XDR custom detection rule. Rebuilt every Monday, whether anyone asked or not.

> **Not a Microsoft project.** The original rules are Microsoft's, under the MIT licence (see [NOTICE](NOTICE)). The conversions are ours, and so is the advice to test them before you trust them.

**Last rebuilt 2026-12-08** from Azure-Sentinel [`b5bbd65`](https://github.com/Azure/Azure-Sentinel/tree/b5bbd65a2d42bdeff51c6002fda66be4b1597a30).

| | Rules | Where |
|---|--:|---|
| Ready to go | 2112 | [`detections/`](detections/), one folder per solution |
| Check first | 449 | [CHECK-FIRST.md](CHECK-FIRST.md). Each one needs a decision from you |
| Can't be converted | 2 | [HEALTH.md](HEALTH.md) |
| Deprecated by Microsoft | 3 | Also [HEALTH.md](HEALTH.md). Switch these off instead |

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

| Solution | Ready | Check first |
|---|--:|--:|
| [42Crunch API Protection](detections/42Crunch%20API%20Protection/) | 11 |  |
| [AbnormalSecurity](detections/AbnormalSecurity/) | 4 |  |
| [Acronis Cyber Protect Cloud](detections/Acronis%20Cyber%20Protect%20Cloud/) | 4 |  |
| [AIShield AI Security Monitoring](detections/AIShield%20AI%20Security%20Monitoring/) | 38 |  |
| [Alsid For AD](detections/Alsid%20For%20AD/) | 12 |  |
| [Amazon Web Services](detections/Amazon%20Web%20Services/) | 55 | [6](CHECK-FIRST.md#amazon-web-services) |
| [Anvilogic](detections/Anvilogic/) | 1 |  |
| [Apache Log4j Vulnerability Detection](detections/Apache%20Log4j%20Vulnerability%20Detection/) | 3 | [1](CHECK-FIRST.md#apache-log4j-vulnerability-detection) |
| [ApacheHTTPServer](detections/ApacheHTTPServer/) | 10 |  |
| [ARGOSCloudSecurity](detections/ARGOSCloudSecurity/) | 1 |  |
| [AristaAwakeSecurity](detections/AristaAwakeSecurity/) | 3 |  |
| [Armorblox](detections/Armorblox/) | 1 |  |
| [AtlassianJiraAudit](detections/AtlassianJiraAudit/) | 10 |  |
| [Attacker Tools Threat Protection Essentials](detections/Attacker%20Tools%20Threat%20Protection%20Essentials/) | 5 |  |
| [Authomize](detections/Authomize/) | 21 |  |
| [AWS Security Hub](detections/AWS%20Security%20Hub/) | 8 |  |
| [Azure Activity](detections/Azure%20Activity/) | 12 | [2](CHECK-FIRST.md#azure-activity) |
| [Azure DDoS Protection](detections/Azure%20DDoS%20Protection/) | 2 |  |
| [Azure Firewall](detections/Azure%20Firewall/) | 8 | [3](CHECK-FIRST.md#azure-firewall) |
| [Azure Key Vault](detections/Azure%20Key%20Vault/) | 2 | [2](CHECK-FIRST.md#azure-key-vault) |
| [Azure SQL Database solution for sentinel](detections/Azure%20SQL%20Database%20solution%20for%20sentinel/) | 10 |  |
| [Azure Web Application Firewall (WAF)](detections/Azure%20Web%20Application%20Firewall%20(WAF)/) | 10 |  |
| [AzureDevOpsAuditing](detections/AzureDevOpsAuditing/) | 18 | [1](CHECK-FIRST.md#azuredevopsauditing) |
| [AzureSecurityBenchmark](detections/AzureSecurityBenchmark/) | 1 |  |
| [Bitglass](detections/Bitglass/) | 10 |  |
| [BitSight](detections/BitSight/) | 2 | [4](CHECK-FIRST.md#bitsight) |
| Blacklens |  | [1](CHECK-FIRST.md#blacklens) |
| [BloodHound Enterprise](detections/BloodHound%20Enterprise/) | 102 |  |
| [Box](detections/Box/) | 10 |  |
| [Business Email Compromise - Financial Fraud](detections/Business%20Email%20Compromise%20-%20Financial%20Fraud/) | 6 | [1](CHECK-FIRST.md#business-email-compromise---financial-fraud) |
| [Cayosoft Guardian](detections/Cayosoft%20Guardian/) | 2 |  |
| [Censys Supplier Risk](detections/Censys%20Supplier%20Risk/) | 1 |  |
| Check Point Cyberint Alerts |  | [2](CHECK-FIRST.md#check-point-cyberint-alerts) |
| [Checkpoint Harmony Email and Collaboration](detections/Checkpoint%20Harmony%20Email%20and%20Collaboration/) | 1 |  |
| [Cisco ISE](detections/Cisco%20ISE/) | 10 |  |
| [Cisco SD-WAN](detections/Cisco%20SD-WAN/) | 3 | [1](CHECK-FIRST.md#cisco-sd-wan) |
| [Cisco Secure Endpoint](detections/Cisco%20Secure%20Endpoint/) | 9 | [2](CHECK-FIRST.md#cisco-secure-endpoint) |
| [CiscoASA](detections/CiscoASA/) | 3 |  |
| [CiscoDuoSecurity](detections/CiscoDuoSecurity/) | 10 |  |
| [CiscoSEG](detections/CiscoSEG/) | 11 |  |
| [CiscoUmbrella](detections/CiscoUmbrella/) | 10 |  |
| [CiscoWSA](detections/CiscoWSA/) | 11 |  |
| [Claroty](detections/Claroty/) | 10 |  |
| [Cloud Identity Threat Protection Essentials](detections/Cloud%20Identity%20Threat%20Protection%20Essentials/) | 2 |  |
| [Cloudflare](detections/Cloudflare/) | 10 |  |
| [Cloudflare CCF](detections/Cloudflare%20CCF/) | 10 |  |
| [Cognni](detections/Cognni/) | 15 |  |
| Commvault Security IQ |  | [1](CHECK-FIRST.md#commvault-security-iq) |
| [ContinuousDiagnostics&Mitigation](detections/ContinuousDiagnostics%26Mitigation/) | 1 |  |
| ContraForce |  | [3](CHECK-FIRST.md#contraforce) |
| [Contrast Protect](detections/Contrast%20Protect/) | 4 |  |
| [ContrastADR](detections/ContrastADR/) | 6 |  |
| [Corelight](detections/Corelight/) | 8 | [2](CHECK-FIRST.md#corelight) |
| [Cortex XDR](detections/Cortex%20XDR/) | 3 |  |
| [CrowdStrike Falcon Endpoint Protection](detections/CrowdStrike%20Falcon%20Endpoint%20Protection/) | 2 |  |
| [CTERA](detections/CTERA/) | 3 | [3](CHECK-FIRST.md#ctera) |
| [CTM360](detections/CTM360/) | 2 |  |
| [CyberArkEPM](detections/CyberArkEPM/) | 10 |  |
| [Cybereinforce](detections/Cybereinforce/) | 18 |  |
| [CybersecurityMaturityModelCertification(CMMC)2.0](detections/CybersecurityMaturityModelCertification(CMMC)2.0/) | 2 |  |
| [Cyble Vision](detections/Cyble%20Vision/) | 45 | [4](CHECK-FIRST.md#cyble-vision) |
| [Cyfirma Attack Surface](detections/Cyfirma%20Attack%20Surface/) | 11 | [1](CHECK-FIRST.md#cyfirma-attack-surface) |
| [Cyfirma Brand Intelligence](detections/Cyfirma%20Brand%20Intelligence/) | 2 | [8](CHECK-FIRST.md#cyfirma-brand-intelligence) |
| [Cyfirma Compromised Accounts](detections/Cyfirma%20Compromised%20Accounts/) | 3 |  |
| [Cyfirma Cyber Intelligence](detections/Cyfirma%20Cyber%20Intelligence/) | 36 |  |
| Cyfirma Digital Risk |  | [14](CHECK-FIRST.md#cyfirma-digital-risk) |
| Cyfirma Vulnerabilities Intel |  | [4](CHECK-FIRST.md#cyfirma-vulnerabilities-intel) |
| [Cynerio](detections/Cynerio/) | 5 |  |
| [CyrenThreatIntelligence](detections/CyrenThreatIntelligence/) | 2 | [1](CHECK-FIRST.md#cyrenthreatintelligence) |
| [D3SmartSOAR](detections/D3SmartSOAR/) | 1 |  |
| [Darktrace](detections/Darktrace/) | 1 | [4](CHECK-FIRST.md#darktrace) |
| [Dataminr Pulse](detections/Dataminr%20Pulse/) | 1 |  |
| Datawiza |  | [1](CHECK-FIRST.md#datawiza) |
| [Datazag](detections/Datazag/) | 1 |  |
| [Delinea Platform](detections/Delinea%20Platform/) | 6 |  |
| Dev 0270 Detection and Hunting |  | [4](CHECK-FIRST.md#dev-0270-detection-and-hunting) |
| [Digital Guardian Data Loss Prevention](detections/Digital%20Guardian%20Data%20Loss%20Prevention/) | 10 |  |
| [Digital Shadows](detections/Digital%20Shadows/) | 2 |  |
| [DNS Essentials](detections/DNS%20Essentials/) | 5 | [4](CHECK-FIRST.md#dns-essentials) |
| [DomainTools CCF](detections/DomainTools%20CCF/) | 4 |  |
| Dragos |  | [1](CHECK-FIRST.md#dragos) |
| [Dynatrace](detections/Dynatrace/) | 3 | [2](CHECK-FIRST.md#dynatrace) |
| [EatonForeseer](detections/EatonForeseer/) | 1 |  |
| [eDCRule](detections/eDCRule/) | 10 |  |
| [Egress Defend](detections/Egress%20Defend/) | 1 | [1](CHECK-FIRST.md#egress-defend) |
| [Endpoint Threat Protection Essentials](detections/Endpoint%20Threat%20Protection%20Essentials/) | 15 |  |
| [Eset Security Management Center](detections/Eset%20Security%20Management%20Center/) | 2 |  |
| [ESETPROTECT](detections/ESETPROTECT/) | 2 |  |
| [ExtraHop](detections/ExtraHop/) | 1 |  |
| [FalconFriday](detections/FalconFriday/) | 23 | [7](CHECK-FIRST.md#falconfriday) |
| [FieldEffectMDR](detections/FieldEffectMDR/) | 1 |  |
| [Filewall for Microsoft 365](detections/Filewall%20for%20Microsoft%20365/) | 2 | [1](CHECK-FIRST.md#filewall-for-microsoft-365) |
| Flare |  | [10](CHECK-FIRST.md#flare) |
| [ForescoutHostPropertyMonitor](detections/ForescoutHostPropertyMonitor/) | 1 |  |
| [Fortinet FortiNDR Cloud](detections/Fortinet%20FortiNDR%20Cloud/) | 1 |  |
| [Fortinet FortiWeb Cloud WAF-as-a-Service connector for Microsoft Sentinel](detections/Fortinet%20FortiWeb%20Cloud%20WAF-as-a-Service%20connector%20for%20Microsoft%20Sentinel/) | 1 |  |
| [GambitSecurity](detections/GambitSecurity/) | 1 |  |
| [GitHub](detections/GitHub/) | 12 | [2](CHECK-FIRST.md#github) |
| [GitLab](detections/GitLab/) | 8 | [1](CHECK-FIRST.md#gitlab) |
| [Global Secure Access](detections/Global%20Secure%20Access/) | 4 | [3](CHECK-FIRST.md#global-secure-access) |
| [Google Cloud Platform Audit Logs](detections/Google%20Cloud%20Platform%20Audit%20Logs/) | 7 |  |
| [Google Cloud Platform Security Command Center](detections/Google%20Cloud%20Platform%20Security%20Command%20Center/) | 5 |  |
| [Google Threat Intelligence](detections/Google%20Threat%20Intelligence/) | 7 | [7](CHECK-FIRST.md#google-threat-intelligence) |
| [GoogleCloudPlatformDNS](detections/GoogleCloudPlatformDNS/) | 11 |  |
| [GoogleCloudPlatformIAM](detections/GoogleCloudPlatformIAM/) | 10 |  |
| [GoogleSecOps](detections/GoogleSecOps/) | 4 |  |
| [GoogleWorkspaceReports](detections/GoogleWorkspaceReports/) | 10 |  |
| GravityZone |  | [1](CHECK-FIRST.md#gravityzone) |
| [GreyNoiseThreatIntelligence](detections/GreyNoiseThreatIntelligence/) | 5 |  |
| HoneyForge |  | [1](CHECK-FIRST.md#honeyforge) |
| [HoneyLabs](detections/HoneyLabs/) | 4 |  |
| iboss |  | [2](CHECK-FIRST.md#iboss) |
| [IllumioSaaS](detections/IllumioSaaS/) | 6 |  |
| [Illusive Platform](detections/Illusive%20Platform/) | 1 |  |
| [ImpervaCloudWAF](detections/ImpervaCloudWAF/) | 10 |  |
| [Infoblox](detections/Infoblox/) | 1 | [1](CHECK-FIRST.md#infoblox) |
| [Infoblox Cloud Data Connector](detections/Infoblox%20Cloud%20Data%20Connector/) | 8 |  |
| [Infoblox NIOS](detections/Infoblox%20NIOS/) | 2 |  |
| [Infoblox SOC Insights](detections/Infoblox%20SOC%20Insights/) | 2 |  |
| Integration for Atlassian Beacon |  | [1](CHECK-FIRST.md#integration-for-atlassian-beacon) |
| [IONIX](detections/IONIX/) | 1 |  |
| IoTOTThreatMonitoringwithDefenderforIoT |  | [15](CHECK-FIRST.md#iototthreatmonitoringwithdefenderforiot) |
| [IronNet IronDefense](detections/IronNet%20IronDefense/) | 1 |  |
| Jamf Protect |  | [3](CHECK-FIRST.md#jamf-protect) |
| Keeper Security |  | [2](CHECK-FIRST.md#keeper-security) |
| [KELABrandControl](detections/KELABrandControl/) | 1 |  |
| [KELAIdentityGuard](detections/KELAIdentityGuard/) | 1 |  |
| [KELAMonitor](detections/KELAMonitor/) | 1 |  |
| [KnowBe4 Defend](detections/KnowBe4%20Defend/) | 1 | [1](CHECK-FIRST.md#knowbe4-defend) |
| [LastPass](detections/LastPass/) | 4 | [1](CHECK-FIRST.md#lastpass) |
| [Lookout](detections/Lookout/) | 5 |  |
| [Lumen Defender Threat Feed](detections/Lumen%20Defender%20Threat%20Feed/) | 7 | [1](CHECK-FIRST.md#lumen-defender-threat-feed) |
| [Malanta Pre-Attack Intelligence & Prevention](detections/Malanta%20Pre-Attack%20Intelligence%20%26%20Prevention/) | 1 | [7](CHECK-FIRST.md#malanta-pre-attack-intelligence--prevention) |
| [Malware Protection Essentials](detections/Malware%20Protection%20Essentials/) | 4 | [2](CHECK-FIRST.md#malware-protection-essentials) |
| [MaturityModelForEventLogManagementM2131](detections/MaturityModelForEventLogManagementM2131/) | 8 |  |
| [McAfee ePolicy Orchestrator](detections/McAfee%20ePolicy%20Orchestrator/) | 14 |  |
| [Microsoft 365](detections/Microsoft%20365/) | 13 | [2](CHECK-FIRST.md#microsoft-365) |
| [Microsoft Active Directory Tier Model](detections/Microsoft%20Active%20Directory%20Tier%20Model/) | 19 |  |
| [Microsoft Business Applications](detections/Microsoft%20Business%20Applications/) | 46 | [3](CHECK-FIRST.md#microsoft-business-applications) |
| [Microsoft Copilot](detections/Microsoft%20Copilot/) | 4 |  |
| [Microsoft Defender for Cloud](detections/Microsoft%20Defender%20for%20Cloud/) | 1 |  |
| [Microsoft Defender for Cloud Apps](detections/Microsoft%20Defender%20for%20Cloud%20Apps/) | 1 |  |
| [Microsoft Defender XDR](detections/Microsoft%20Defender%20XDR/) | 37 | [3](CHECK-FIRST.md#microsoft-defender-xdr) |
| [Microsoft Entra ID](detections/Microsoft%20Entra%20ID/) | 65 | [8](CHECK-FIRST.md#microsoft-entra-id) |
| [Microsoft Entra ID Protection](detections/Microsoft%20Entra%20ID%20Protection/) | 1 |  |
| [Microsoft Exchange Security - Exchange On-Premises](detections/Microsoft%20Exchange%20Security%20-%20Exchange%20On-Premises/) | 2 |  |
| [Microsoft Purview](detections/Microsoft%20Purview/) | 2 |  |
| [MicrosoftDefenderForEndpoint](detections/MicrosoftDefenderForEndpoint/) | 1 |  |
| [MicrosoftPurviewInsiderRiskManagement](detections/MicrosoftPurviewInsiderRiskManagement/) | 4 | [1](CHECK-FIRST.md#microsoftpurviewinsiderriskmanagement) |
| [Mimecast](detections/Mimecast/) | 13 |  |
| [MimecastAudit](detections/MimecastAudit/) | 1 |  |
| [MimecastSEG](detections/MimecastSEG/) | 9 |  |
| [MimecastTTP](detections/MimecastTTP/) | 3 |  |
| [Morphisec](detections/Morphisec/) | 2 | [1](CHECK-FIRST.md#morphisec) |
| [Multi Cloud Attack Coverage Essentials - Resource Abuse](detections/Multi%20Cloud%20Attack%20Coverage%20Essentials%20-%20Resource%20Abuse/) | 8 | [1](CHECK-FIRST.md#multi-cloud-attack-coverage-essentials---resource-abuse) |
| [Nasuni](detections/Nasuni/) | 1 | [1](CHECK-FIRST.md#nasuni) |
| [NetClean ProActive](detections/NetClean%20ProActive/) | 1 |  |
| [NetcraftIntegrationGateway](detections/NetcraftIntegrationGateway/) | 15 | [1](CHECK-FIRST.md#netcraftintegrationgateway) |
| [NetskopeAlertEvents](detections/NetskopeAlertEvents/) | 3 |  |
| [Netskopev2](detections/Netskopev2/) | 3 | [1](CHECK-FIRST.md#netskopev2) |
| [NetskopeWebTx](detections/NetskopeWebTx/) | 10 |  |
| [Network Session Essentials](detections/Network%20Session%20Essentials/) | 3 | [6](CHECK-FIRST.md#network-session-essentials) |
| [Network Threat Protection Essentials](detections/Network%20Threat%20Protection%20Essentials/) | 2 |  |
| [NGINX HTTP Server](detections/NGINX%20HTTP%20Server/) | 9 | [1](CHECK-FIRST.md#nginx-http-server) |
| [NISTSP80053](detections/NISTSP80053/) | 1 |  |
| [Okta Single Sign-On](detections/Okta%20Single%20Sign-On/) | 9 |  |
| [Oracle Cloud Infrastructure](detections/Oracle%20Cloud%20Infrastructure/) | 10 |  |
| [OracleDatabaseAudit](detections/OracleDatabaseAudit/) | 10 |  |
| [OracleWebLogicServer](detections/OracleWebLogicServer/) | 10 |  |
| [Other detections](detections/Other%20detections/) | 135 | [32](CHECK-FIRST.md#other-detections) |
| [Palo Alto Cortex XDR](detections/Palo%20Alto%20Cortex%20XDR/) | 3 |  |
| [PaloAlto-PAN-OS](detections/PaloAlto-PAN-OS/) | 5 |  |
| [PaloAltoCDL](detections/PaloAltoCDL/) | 10 |  |
| [PaloAltoPrismaCloud](detections/PaloAltoPrismaCloud/) | 11 |  |
| [Pathlock_TDnR](detections/Pathlock_TDnR/) | 77 |  |
| [PingFederate](detections/PingFederate/) | 11 |  |
| [PolySwarm](detections/PolySwarm/) | 1 | [2](CHECK-FIRST.md#polyswarm) |
| [Prancer PenSuiteAI Integration](detections/Prancer%20PenSuiteAI%20Integration/) | 10 | [1](CHECK-FIRST.md#prancer-pensuiteai-integration) |
| [Privara Unmask](detections/Privara%20Unmask/) | 5 |  |
| [PRODAFT USTA - Account Takeover Prevention](detections/PRODAFT%20USTA%20-%20Account%20Takeover%20Prevention/) | 2 |  |
| [PRODAFT USTA - IoC Threat Intelligence](detections/PRODAFT%20USTA%20-%20IoC%20Threat%20Intelligence/) | 3 |  |
| PRODAFT USTA - Payment Card Fraud Intelligence |  | [2](CHECK-FIRST.md#prodaft-usta---payment-card-fraud-intelligence) |
| [Proofpoint On demand(POD) Email Security](detections/Proofpoint%20On%20demand(POD)%20Email%20Security/) | 10 |  |
| [ProofPointTap](detections/ProofPointTap/) | 2 |  |
| [Pulse Connect Secure](detections/Pulse%20Connect%20Secure/) | 2 |  |
| [PulumiCloudAuditLogs](detections/PulumiCloudAuditLogs/) | 3 |  |
| Pure Storage |  | [3](CHECK-FIRST.md#pure-storage) |
| [QCryptonPQCEngine](detections/QCryptonPQCEngine/) | 6 |  |
| [QCryptonPQCProxy](detections/QCryptonPQCProxy/) | 6 |  |
| [QCryptonPQCScanner](detections/QCryptonPQCScanner/) | 6 |  |
| [QCryptonPQCScannerAgent](detections/QCryptonPQCScannerAgent/) | 6 |  |
| [QCryptonPQCVPNOverlay](detections/QCryptonPQCVPNOverlay/) | 5 | [1](CHECK-FIRST.md#qcryptonpqcvpnoverlay) |
| [QualysVM](detections/QualysVM/) | 2 |  |
| [Quokka](detections/Quokka/) | 1 |  |
| [Radiflow](detections/Radiflow/) | 8 |  |
| [Recorded Future](detections/Recorded%20Future/) | 3 | [5](CHECK-FIRST.md#recorded-future) |
| Recorded Future Identity |  | [1](CHECK-FIRST.md#recorded-future-identity) |
| [Red Canary](detections/Red%20Canary/) | 1 |  |
| [Red Sift](detections/Red%20Sift/) | 5 |  |
| [RedRays SAP Security Findings](detections/RedRays%20SAP%20Security%20Findings/) | 6 |  |
| [RidgeSecurity](detections/RidgeSecurity/) | 2 |  |
| [RSAIDPlus_AdminLogs_Connector](detections/RSAIDPlus_AdminLogs_Connector/) | 1 |  |
| RubrikSecurityCloud |  | [5](CHECK-FIRST.md#rubriksecuritycloud) |
| [SailPointIdentityNow](detections/SailPointIdentityNow/) | 6 |  |
| [Salesforce Service Cloud](detections/Salesforce%20Service%20Cloud/) | 3 |  |
| [Samsung Knox Asset Intelligence](detections/Samsung%20Knox%20Asset%20Intelligence/) | 1 | [7](CHECK-FIRST.md#samsung-knox-asset-intelligence) |
| [SAP BTP](detections/SAP%20BTP/) | 17 |  |
| [SAP ETD Cloud](detections/SAP%20ETD%20Cloud/) | 4 | [2](CHECK-FIRST.md#sap-etd-cloud) |
| [SAP LogServ](detections/SAP%20LogServ/) | 4 |  |
| [SecurityThreatEssentialSolution](detections/SecurityThreatEssentialSolution/) | 6 | [1](CHECK-FIRST.md#securitythreatessentialsolution) |
| [Semperis Directory Services Protector](detections/Semperis%20Directory%20Services%20Protector/) | 6 | [2](CHECK-FIRST.md#semperis-directory-services-protector) |
| [SenservaPro](detections/SenservaPro/) | 15 |  |
| [SentinelOne](detections/SentinelOne/) | 11 |  |
| [Silverfort](detections/Silverfort/) | 20 |  |
| SINEC Security Guard |  | [1](CHECK-FIRST.md#sinec-security-guard) |
| [SlackAudit](detections/SlackAudit/) | 8 | [1](CHECK-FIRST.md#slackaudit) |
| [Snowflake](detections/Snowflake/) | 10 |  |
| [SOC Prime CCF](detections/SOC%20Prime%20CCF/) | 2 | [1](CHECK-FIRST.md#soc-prime-ccf) |
| [SOCRadar](detections/SOCRadar/) | 2 | [1](CHECK-FIRST.md#socradar) |
| [SonicWall Cloud Secure Edge](detections/SonicWall%20Cloud%20Secure%20Edge/) | 6 | [1](CHECK-FIRST.md#sonicwall-cloud-secure-edge) |
| [SonicWall Firewall](detections/SonicWall%20Firewall/) | 2 |  |
| [SonraiSecurity](detections/SonraiSecurity/) | 9 |  |
| [Sophos XG Firewall](detections/Sophos%20XG%20Firewall/) | 2 |  |
| [Speculus Threat Intelligence](detections/Speculus%20Threat%20Intelligence/) | 2 | [1](CHECK-FIRST.md#speculus-threat-intelligence) |
| [SpyCloud Enterprise Protection](detections/SpyCloud%20Enterprise%20Protection/) | 2 |  |
| [SpyCloud Enterprise Protection CCF](detections/SpyCloud%20Enterprise%20Protection%20CCF/) | 3 |  |
| Squadra Technologies SecRmm |  | [1](CHECK-FIRST.md#squadra-technologies-secrmm) |
| [StealthTalk](detections/StealthTalk/) | 4 |  |
| [StratoSecure](detections/StratoSecure/) | 4 | [2](CHECK-FIRST.md#stratosecure) |
| [Symantec Endpoint Protection](detections/Symantec%20Endpoint%20Protection/) | 2 |  |
| [Symantec VIP](detections/Symantec%20VIP/) | 2 |  |
| [SymantecProxySG](detections/SymantecProxySG/) | 2 |  |
| [SynqlyIntegrationConnector](detections/SynqlyIntegrationConnector/) | 1 |  |
| [Syslog](detections/Syslog/) | 6 | [1](CHECK-FIRST.md#syslog) |
| [TacitRedThreatIntelligence](detections/TacitRedThreatIntelligence/) | 2 |  |
| [Tailscale (CCF)](detections/Tailscale%20(CCF)/) | 24 |  |
| [Tanium](detections/Tanium/) | 1 |  |
| [Tenable App](detections/Tenable%20App/) | 12 |  |
| [TenableAD](detections/TenableAD/) | 12 |  |
| [Theom](detections/Theom/) | 20 |  |
| ThinkstCanary |  | [1](CHECK-FIRST.md#thinkstcanary) |
| [Threat Intelligence](detections/Threat%20Intelligence/) | 38 | [13](CHECK-FIRST.md#threat-intelligence) |
| [Threat Intelligence (NEW)](detections/Threat%20Intelligence%20(NEW)/) | 38 | [14](CHECK-FIRST.md#threat-intelligence-new) |
| [ThreatConnect](detections/ThreatConnect/) | 5 |  |
| [Tomcat](detections/Tomcat/) | 9 | [1](CHECK-FIRST.md#tomcat) |
| [Trend Micro Apex One](detections/Trend%20Micro%20Apex%20One/) | 10 |  |
| [Trend Micro Cloud App Security](detections/Trend%20Micro%20Cloud%20App%20Security/) | 10 |  |
| [Trend Micro Vision One](detections/Trend%20Micro%20Vision%20One/) | 1 |  |
| [TrendAI Vision One(CCF)](detections/TrendAI%20Vision%20One(CCF)/) | 1 |  |
| [Ubiquiti UniFi](detections/Ubiquiti%20UniFi/) | 10 |  |
| [UniFi Site Manager (CCF)](detections/UniFi%20Site%20Manager%20(CCF)/) | 22 |  |
| [Uniqkey](detections/Uniqkey/) | 8 |  |
| [Utimaco Enterprise Secure Key Manager](detections/Utimaco%20Enterprise%20Secure%20Key%20Manager/) | 3 |  |
| Vaikora-AzureSecurityCenter |  | [2](CHECK-FIRST.md#vaikora-azuresecuritycenter) |
| [Vaikora-O365](detections/Vaikora-O365/) | 3 |  |
| [Vaikora-Sentinel](detections/Vaikora-Sentinel/) | 3 |  |
| Valence Security |  | [1](CHECK-FIRST.md#valence-security) |
| [ValimailEnforce](detections/ValimailEnforce/) | 4 |  |
| [vArmour Application Controller](detections/vArmour%20Application%20Controller/) | 1 |  |
| [VaronisSaaS](detections/VaronisSaaS/) | 4 |  |
| [Vectra AI Detect](detections/Vectra%20AI%20Detect/) | 7 |  |
| [Vectra XDR](detections/Vectra%20XDR/) | 9 |  |
| [Veeam](detections/Veeam/) | 2 | [130](CHECK-FIRST.md#veeam) |
| Veritas NetBackup |  | [2](CHECK-FIRST.md#veritas-netbackup) |
| [VersasecCMS](detections/VersasecCMS/) | 1 |  |
| [Visa Threat Intelligence (VTI)](detections/Visa%20Threat%20Intelligence%20(VTI)/) | 2 |  |
| [VMware Carbon Black Cloud](detections/VMware%20Carbon%20Black%20Cloud/) | 2 |  |
| [VMware SD-WAN and SASE](detections/VMware%20SD-WAN%20and%20SASE/) | 6 | [8](CHECK-FIRST.md#vmware-sd-wan-and-sase) |
| [VMware vCenter](detections/VMware%20vCenter/) | 2 |  |
| [VMWareESXi](detections/VMWareESXi/) | 14 |  |
| [Votiro](detections/Votiro/) | 2 |  |
| [Web Session Essentials](detections/Web%20Session%20Essentials/) | 14 | [1](CHECK-FIRST.md#web-session-essentials) |
| [Web Shells Threat Protection](detections/Web%20Shells%20Threat%20Protection/) | 2 | [1](CHECK-FIRST.md#web-shells-threat-protection) |
| [Whisper](detections/Whisper/) | 7 | [1](CHECK-FIRST.md#whisper) |
| [WhoisFreaks](detections/WhoisFreaks/) | 3 | [1](CHECK-FIRST.md#whoisfreaks) |
| WhoisXML API |  | [6](CHECK-FIRST.md#whoisxml-api) |
| [Windows Forwarded Events](detections/Windows%20Forwarded%20Events/) | 4 |  |
| [Windows Security Events](detections/Windows%20Security%20Events/) | 13 | [8](CHECK-FIRST.md#windows-security-events) |
| [Windows Server DNS](detections/Windows%20Server%20DNS/) | 4 | [1](CHECK-FIRST.md#windows-server-dns) |
| [XBOW](detections/XBOW/) | 4 |  |
| [XposedOrNot](detections/XposedOrNot/) | 1 |  |
| [ZeroFox](detections/ZeroFox/) | 4 |  |
| [ZeroNetworks](detections/ZeroNetworks/) | 3 |  |
| [ZeroTrust(TIC3.0)](detections/ZeroTrust(TIC3.0)/) | 1 |  |
| [Zinc Open Source](detections/Zinc%20Open%20Source/) | 1 | [1](CHECK-FIRST.md#zinc-open-source) |
| [Zscaler Internet Access](detections/Zscaler%20Internet%20Access/) | 2 |  |
| [Zscaler Private Access (ZPA)](detections/Zscaler%20Private%20Access%20(ZPA)/) | 9 | [1](CHECK-FIRST.md#zscaler-private-access-zpa) |

## Found something broken?

Open an issue with the rule's name and what happened. If the original rule is the culprit, the fix belongs in [Azure-Sentinel](https://github.com/Azure/Azure-Sentinel), and this repo picks it up the following Monday.

Made with the free [IT Professor rule converter](https://itprofessor.cloud/rule-converter/).
