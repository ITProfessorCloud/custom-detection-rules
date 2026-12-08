# Custom detection rules: every Content Hub rule, ready for Defender XDR

Every analytics rule in Microsoft's [Azure-Sentinel](https://github.com/Azure/Azure-Sentinel) repository, converted to a **Microsoft Defender XDR custom detection**, ready to deploy with the Graph API. Rebuilt every Monday from the latest rules.

Converted with the free [IT Professor rule converter](https://itprofessor.cloud/rule-converter/). Use the converter for your own rules, or to change a rule's schedule, entities or severity before you deploy it.

> **This is not a Microsoft project.** The original rules are Microsoft's, under the MIT licence (see [NOTICE](NOTICE)). The conversions are provided as they are. Test every rule in Advanced Hunting before you rely on it.

**Updated 2026-12-08** from Azure-Sentinel [`b5bbd65`](https://github.com/Azure/Azure-Sentinel/tree/b5bbd65a2d42bdeff51c6002fda66be4b1597a30): 2566 rules.

| | Rules | Where |
|---|--:|---|
| **Ready** to deploy | 2112 | [`detections/ready/`](detections/ready/) |
| **Check first**: converted, with something to confirm in your tenant | 449 | [`detections/check-first/`](detections/check-first/), each folder's README says what |
| **Needs a fix**: can't be converted as it is | 2 | [HEALTH.md](HEALTH.md) |
| **Deprecated** by Microsoft: turn these off instead | 3 | [HEALTH.md](HEALTH.md) |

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

| Solution | Ready | Check first | Needs a fix |
|---|--:|--:|--:|
| 42Crunch API Protection | [11](detections/ready/42Crunch%20API%20Protection/) |  |  |
| AbnormalSecurity | [4](detections/ready/AbnormalSecurity/) |  |  |
| Acronis Cyber Protect Cloud | [4](detections/ready/Acronis%20Cyber%20Protect%20Cloud/) |  |  |
| AIShield AI Security Monitoring | [38](detections/ready/AIShield%20AI%20Security%20Monitoring/) |  |  |
| Alsid For AD | [12](detections/ready/Alsid%20For%20AD/) |  |  |
| Amazon Web Services | [55](detections/ready/Amazon%20Web%20Services/) | [6](detections/check-first/Amazon%20Web%20Services/) |  |
| Anvilogic | [1](detections/ready/Anvilogic/) |  |  |
| Apache Log4j Vulnerability Detection | [3](detections/ready/Apache%20Log4j%20Vulnerability%20Detection/) | [1](detections/check-first/Apache%20Log4j%20Vulnerability%20Detection/) |  |
| ApacheHTTPServer | [10](detections/ready/ApacheHTTPServer/) |  |  |
| ARGOSCloudSecurity | [1](detections/ready/ARGOSCloudSecurity/) |  |  |
| AristaAwakeSecurity | [3](detections/ready/AristaAwakeSecurity/) |  |  |
| Armorblox | [1](detections/ready/Armorblox/) |  |  |
| AtlassianJiraAudit | [10](detections/ready/AtlassianJiraAudit/) |  |  |
| Attacker Tools Threat Protection Essentials | [5](detections/ready/Attacker%20Tools%20Threat%20Protection%20Essentials/) |  |  |
| Authomize | [21](detections/ready/Authomize/) |  |  |
| AWS Security Hub | [8](detections/ready/AWS%20Security%20Hub/) |  |  |
| Azure Activity | [12](detections/ready/Azure%20Activity/) | [2](detections/check-first/Azure%20Activity/) |  |
| Azure DDoS Protection | [2](detections/ready/Azure%20DDoS%20Protection/) |  |  |
| Azure Firewall | [8](detections/ready/Azure%20Firewall/) | [3](detections/check-first/Azure%20Firewall/) |  |
| Azure Key Vault | [2](detections/ready/Azure%20Key%20Vault/) | [2](detections/check-first/Azure%20Key%20Vault/) |  |
| Azure SQL Database solution for sentinel | [10](detections/ready/Azure%20SQL%20Database%20solution%20for%20sentinel/) |  |  |
| Azure Web Application Firewall (WAF) | [10](detections/ready/Azure%20Web%20Application%20Firewall%20(WAF)/) |  |  |
| AzureDevOpsAuditing | [18](detections/ready/AzureDevOpsAuditing/) | [1](detections/check-first/AzureDevOpsAuditing/) |  |
| AzureSecurityBenchmark | [1](detections/ready/AzureSecurityBenchmark/) |  |  |
| Bitglass | [10](detections/ready/Bitglass/) |  |  |
| BitSight | [2](detections/ready/BitSight/) | [4](detections/check-first/BitSight/) |  |
| Blacklens |  | [1](detections/check-first/Blacklens/) |  |
| BloodHound Enterprise | [102](detections/ready/BloodHound%20Enterprise/) |  |  |
| Box | [10](detections/ready/Box/) |  |  |
| Business Email Compromise - Financial Fraud | [6](detections/ready/Business%20Email%20Compromise%20-%20Financial%20Fraud/) | [1](detections/check-first/Business%20Email%20Compromise%20-%20Financial%20Fraud/) |  |
| Cayosoft Guardian | [2](detections/ready/Cayosoft%20Guardian/) |  |  |
| Censys Supplier Risk | [1](detections/ready/Censys%20Supplier%20Risk/) |  |  |
| Check Point Cyberint Alerts |  | [2](detections/check-first/Check%20Point%20Cyberint%20Alerts/) |  |
| Checkpoint Harmony Email and Collaboration | [1](detections/ready/Checkpoint%20Harmony%20Email%20and%20Collaboration/) |  |  |
| Cisco ISE | [10](detections/ready/Cisco%20ISE/) |  |  |
| Cisco SD-WAN | [3](detections/ready/Cisco%20SD-WAN/) | [1](detections/check-first/Cisco%20SD-WAN/) |  |
| Cisco Secure Endpoint | [9](detections/ready/Cisco%20Secure%20Endpoint/) | [2](detections/check-first/Cisco%20Secure%20Endpoint/) |  |
| CiscoASA | [3](detections/ready/CiscoASA/) |  |  |
| CiscoDuoSecurity | [10](detections/ready/CiscoDuoSecurity/) |  |  |
| CiscoSEG | [11](detections/ready/CiscoSEG/) |  |  |
| CiscoUmbrella | [10](detections/ready/CiscoUmbrella/) |  |  |
| CiscoWSA | [11](detections/ready/CiscoWSA/) |  |  |
| Claroty | [10](detections/ready/Claroty/) |  |  |
| Cloud Identity Threat Protection Essentials | [2](detections/ready/Cloud%20Identity%20Threat%20Protection%20Essentials/) |  |  |
| Cloudflare | [10](detections/ready/Cloudflare/) |  |  |
| Cloudflare CCF | [10](detections/ready/Cloudflare%20CCF/) |  |  |
| Cognni | [15](detections/ready/Cognni/) |  |  |
| Commvault Security IQ |  | [1](detections/check-first/Commvault%20Security%20IQ/) |  |
| ContinuousDiagnostics&Mitigation | [1](detections/ready/ContinuousDiagnostics%26Mitigation/) |  |  |
| ContraForce |  | [3](detections/check-first/ContraForce/) |  |
| Contrast Protect | [4](detections/ready/Contrast%20Protect/) |  |  |
| ContrastADR | [6](detections/ready/ContrastADR/) |  |  |
| Corelight | [8](detections/ready/Corelight/) | [2](detections/check-first/Corelight/) |  |
| Cortex XDR | [3](detections/ready/Cortex%20XDR/) |  |  |
| CrowdStrike Falcon Endpoint Protection | [2](detections/ready/CrowdStrike%20Falcon%20Endpoint%20Protection/) |  |  |
| CTERA | [3](detections/ready/CTERA/) | [3](detections/check-first/CTERA/) |  |
| CTM360 | [2](detections/ready/CTM360/) |  |  |
| CyberArkEPM | [10](detections/ready/CyberArkEPM/) |  |  |
| Cybereinforce | [18](detections/ready/Cybereinforce/) |  |  |
| CybersecurityMaturityModelCertification(CMMC)2.0 | [2](detections/ready/CybersecurityMaturityModelCertification(CMMC)2.0/) |  |  |
| Cyble Vision | [45](detections/ready/Cyble%20Vision/) | [4](detections/check-first/Cyble%20Vision/) |  |
| Cyfirma Attack Surface | [11](detections/ready/Cyfirma%20Attack%20Surface/) | [1](detections/check-first/Cyfirma%20Attack%20Surface/) |  |
| Cyfirma Brand Intelligence | [2](detections/ready/Cyfirma%20Brand%20Intelligence/) | [8](detections/check-first/Cyfirma%20Brand%20Intelligence/) |  |
| Cyfirma Compromised Accounts | [3](detections/ready/Cyfirma%20Compromised%20Accounts/) |  |  |
| Cyfirma Cyber Intelligence | [36](detections/ready/Cyfirma%20Cyber%20Intelligence/) |  |  |
| Cyfirma Digital Risk |  | [14](detections/check-first/Cyfirma%20Digital%20Risk/) |  |
| Cyfirma Vulnerabilities Intel |  | [4](detections/check-first/Cyfirma%20Vulnerabilities%20Intel/) |  |
| Cynerio | [5](detections/ready/Cynerio/) |  |  |
| CyrenThreatIntelligence | [2](detections/ready/CyrenThreatIntelligence/) | [1](detections/check-first/CyrenThreatIntelligence/) |  |
| D3SmartSOAR | [1](detections/ready/D3SmartSOAR/) |  |  |
| Darktrace | [1](detections/ready/Darktrace/) | [4](detections/check-first/Darktrace/) |  |
| Dataminr Pulse | [1](detections/ready/Dataminr%20Pulse/) |  |  |
| Datawiza |  | [1](detections/check-first/Datawiza/) |  |
| Datazag | [1](detections/ready/Datazag/) |  |  |
| Delinea Platform | [6](detections/ready/Delinea%20Platform/) |  |  |
| Dev 0270 Detection and Hunting |  | [4](detections/check-first/Dev%200270%20Detection%20and%20Hunting/) |  |
| Digital Guardian Data Loss Prevention | [10](detections/ready/Digital%20Guardian%20Data%20Loss%20Prevention/) |  |  |
| Digital Shadows | [2](detections/ready/Digital%20Shadows/) |  |  |
| DNS Essentials | [5](detections/ready/DNS%20Essentials/) | [4](detections/check-first/DNS%20Essentials/) |  |
| DomainTools CCF | [4](detections/ready/DomainTools%20CCF/) |  |  |
| Dragos |  | [1](detections/check-first/Dragos/) |  |
| Dynatrace | [3](detections/ready/Dynatrace/) | [2](detections/check-first/Dynatrace/) |  |
| EatonForeseer | [1](detections/ready/EatonForeseer/) |  |  |
| eDCRule | [10](detections/ready/eDCRule/) |  |  |
| Egress Defend | [1](detections/ready/Egress%20Defend/) | [1](detections/check-first/Egress%20Defend/) |  |
| Endpoint Threat Protection Essentials | [15](detections/ready/Endpoint%20Threat%20Protection%20Essentials/) |  |  |
| Eset Security Management Center | [2](detections/ready/Eset%20Security%20Management%20Center/) |  |  |
| ESETPROTECT | [2](detections/ready/ESETPROTECT/) |  |  |
| ExtraHop | [1](detections/ready/ExtraHop/) |  |  |
| FalconFriday | [23](detections/ready/FalconFriday/) | [7](detections/check-first/FalconFriday/) |  |
| FieldEffectMDR | [1](detections/ready/FieldEffectMDR/) |  |  |
| Filewall for Microsoft 365 | [2](detections/ready/Filewall%20for%20Microsoft%20365/) | [1](detections/check-first/Filewall%20for%20Microsoft%20365/) |  |
| Flare |  | [10](detections/check-first/Flare/) |  |
| ForescoutHostPropertyMonitor | [1](detections/ready/ForescoutHostPropertyMonitor/) |  |  |
| Fortinet FortiNDR Cloud | [1](detections/ready/Fortinet%20FortiNDR%20Cloud/) |  |  |
| Fortinet FortiWeb Cloud WAF-as-a-Service connector for Microsoft Sentinel | [1](detections/ready/Fortinet%20FortiWeb%20Cloud%20WAF-as-a-Service%20connector%20for%20Microsoft%20Sentinel/) |  |  |
| GambitSecurity | [1](detections/ready/GambitSecurity/) |  |  |
| GitHub | [12](detections/ready/GitHub/) | [2](detections/check-first/GitHub/) |  |
| GitLab | [8](detections/ready/GitLab/) | [1](detections/check-first/GitLab/) |  |
| Global Secure Access | [4](detections/ready/Global%20Secure%20Access/) | [3](detections/check-first/Global%20Secure%20Access/) |  |
| Google Cloud Platform Audit Logs | [7](detections/ready/Google%20Cloud%20Platform%20Audit%20Logs/) |  |  |
| Google Cloud Platform Security Command Center | [5](detections/ready/Google%20Cloud%20Platform%20Security%20Command%20Center/) |  |  |
| Google Threat Intelligence | [7](detections/ready/Google%20Threat%20Intelligence/) | [7](detections/check-first/Google%20Threat%20Intelligence/) |  |
| GoogleCloudPlatformDNS | [11](detections/ready/GoogleCloudPlatformDNS/) |  |  |
| GoogleCloudPlatformIAM | [10](detections/ready/GoogleCloudPlatformIAM/) |  |  |
| GoogleSecOps | [4](detections/ready/GoogleSecOps/) |  |  |
| GoogleWorkspaceReports | [10](detections/ready/GoogleWorkspaceReports/) |  |  |
| GravityZone |  | [1](detections/check-first/GravityZone/) |  |
| GreyNoiseThreatIntelligence | [5](detections/ready/GreyNoiseThreatIntelligence/) |  |  |
| HoneyForge |  | [1](detections/check-first/HoneyForge/) |  |
| HoneyLabs | [4](detections/ready/HoneyLabs/) |  |  |
| iboss |  | [2](detections/check-first/iboss/) |  |
| IllumioSaaS | [6](detections/ready/IllumioSaaS/) |  |  |
| Illusive Platform | [1](detections/ready/Illusive%20Platform/) |  |  |
| ImpervaCloudWAF | [10](detections/ready/ImpervaCloudWAF/) |  |  |
| Infoblox | [1](detections/ready/Infoblox/) | [1](detections/check-first/Infoblox/) |  |
| Infoblox Cloud Data Connector | [8](detections/ready/Infoblox%20Cloud%20Data%20Connector/) |  |  |
| Infoblox NIOS | [2](detections/ready/Infoblox%20NIOS/) |  |  |
| Infoblox SOC Insights | [2](detections/ready/Infoblox%20SOC%20Insights/) |  |  |
| Integration for Atlassian Beacon |  | [1](detections/check-first/Integration%20for%20Atlassian%20Beacon/) |  |
| IONIX | [1](detections/ready/IONIX/) |  |  |
| IoTOTThreatMonitoringwithDefenderforIoT |  | [15](detections/check-first/IoTOTThreatMonitoringwithDefenderforIoT/) |  |
| IronNet IronDefense | [1](detections/ready/IronNet%20IronDefense/) |  |  |
| Jamf Protect |  | [3](detections/check-first/Jamf%20Protect/) |  |
| Keeper Security |  | [2](detections/check-first/Keeper%20Security/) |  |
| KELABrandControl | [1](detections/ready/KELABrandControl/) |  |  |
| KELAIdentityGuard | [1](detections/ready/KELAIdentityGuard/) |  |  |
| KELAMonitor | [1](detections/ready/KELAMonitor/) |  |  |
| KnowBe4 Defend | [1](detections/ready/KnowBe4%20Defend/) | [1](detections/check-first/KnowBe4%20Defend/) |  |
| LastPass | [4](detections/ready/LastPass/) | [1](detections/check-first/LastPass/) |  |
| Lookout | [5](detections/ready/Lookout/) |  |  |
| Lumen Defender Threat Feed | [7](detections/ready/Lumen%20Defender%20Threat%20Feed/) | [1](detections/check-first/Lumen%20Defender%20Threat%20Feed/) |  |
| Malanta Pre-Attack Intelligence & Prevention | [1](detections/ready/Malanta%20Pre-Attack%20Intelligence%20%26%20Prevention/) | [7](detections/check-first/Malanta%20Pre-Attack%20Intelligence%20%26%20Prevention/) |  |
| Malware Protection Essentials | [4](detections/ready/Malware%20Protection%20Essentials/) | [2](detections/check-first/Malware%20Protection%20Essentials/) |  |
| MaturityModelForEventLogManagementM2131 | [8](detections/ready/MaturityModelForEventLogManagementM2131/) |  |  |
| McAfee ePolicy Orchestrator | [14](detections/ready/McAfee%20ePolicy%20Orchestrator/) |  |  |
| Microsoft 365 | [13](detections/ready/Microsoft%20365/) | [2](detections/check-first/Microsoft%20365/) |  |
| Microsoft Active Directory Tier Model | [19](detections/ready/Microsoft%20Active%20Directory%20Tier%20Model/) |  |  |
| Microsoft Business Applications | [46](detections/ready/Microsoft%20Business%20Applications/) | [3](detections/check-first/Microsoft%20Business%20Applications/) |  |
| Microsoft Copilot | [4](detections/ready/Microsoft%20Copilot/) |  |  |
| Microsoft Defender for Cloud | [1](detections/ready/Microsoft%20Defender%20for%20Cloud/) |  |  |
| Microsoft Defender for Cloud Apps | [1](detections/ready/Microsoft%20Defender%20for%20Cloud%20Apps/) |  |  |
| Microsoft Defender XDR | [37](detections/ready/Microsoft%20Defender%20XDR/) | [3](detections/check-first/Microsoft%20Defender%20XDR/) |  |
| Microsoft Entra ID | [65](detections/ready/Microsoft%20Entra%20ID/) | [8](detections/check-first/Microsoft%20Entra%20ID/) |  |
| Microsoft Entra ID Protection | [1](detections/ready/Microsoft%20Entra%20ID%20Protection/) |  |  |
| Microsoft Exchange Security - Exchange On-Premises | [2](detections/ready/Microsoft%20Exchange%20Security%20-%20Exchange%20On-Premises/) |  |  |
| Microsoft Purview | [2](detections/ready/Microsoft%20Purview/) |  |  |
| MicrosoftDefenderForEndpoint | [1](detections/ready/MicrosoftDefenderForEndpoint/) |  |  |
| MicrosoftPurviewInsiderRiskManagement | [4](detections/ready/MicrosoftPurviewInsiderRiskManagement/) | [1](detections/check-first/MicrosoftPurviewInsiderRiskManagement/) |  |
| Mimecast | [13](detections/ready/Mimecast/) |  |  |
| MimecastAudit | [1](detections/ready/MimecastAudit/) |  |  |
| MimecastSEG | [9](detections/ready/MimecastSEG/) |  |  |
| MimecastTTP | [3](detections/ready/MimecastTTP/) |  |  |
| Morphisec | [2](detections/ready/Morphisec/) | [1](detections/check-first/Morphisec/) |  |
| Multi Cloud Attack Coverage Essentials - Resource Abuse | [8](detections/ready/Multi%20Cloud%20Attack%20Coverage%20Essentials%20-%20Resource%20Abuse/) | [1](detections/check-first/Multi%20Cloud%20Attack%20Coverage%20Essentials%20-%20Resource%20Abuse/) |  |
| Nasuni | [1](detections/ready/Nasuni/) | [1](detections/check-first/Nasuni/) |  |
| NetClean ProActive | [1](detections/ready/NetClean%20ProActive/) |  |  |
| NetcraftIntegrationGateway | [15](detections/ready/NetcraftIntegrationGateway/) | [1](detections/check-first/NetcraftIntegrationGateway/) |  |
| NetskopeAlertEvents | [3](detections/ready/NetskopeAlertEvents/) |  |  |
| Netskopev2 | [3](detections/ready/Netskopev2/) | [1](detections/check-first/Netskopev2/) |  |
| NetskopeWebTx | [10](detections/ready/NetskopeWebTx/) |  |  |
| Network Session Essentials | [3](detections/ready/Network%20Session%20Essentials/) | [6](detections/check-first/Network%20Session%20Essentials/) |  |
| Network Threat Protection Essentials | [2](detections/ready/Network%20Threat%20Protection%20Essentials/) |  |  |
| NGINX HTTP Server | [9](detections/ready/NGINX%20HTTP%20Server/) | [1](detections/check-first/NGINX%20HTTP%20Server/) |  |
| NISTSP80053 | [1](detections/ready/NISTSP80053/) |  |  |
| Okta Single Sign-On | [9](detections/ready/Okta%20Single%20Sign-On/) |  |  |
| Oracle Cloud Infrastructure | [10](detections/ready/Oracle%20Cloud%20Infrastructure/) |  |  |
| OracleDatabaseAudit | [10](detections/ready/OracleDatabaseAudit/) |  |  |
| OracleWebLogicServer | [10](detections/ready/OracleWebLogicServer/) |  |  |
| Other detections | [135](detections/ready/Other%20detections/) | [32](detections/check-first/Other%20detections/) |  |
| Palo Alto Cortex XDR | [3](detections/ready/Palo%20Alto%20Cortex%20XDR/) |  |  |
| PaloAlto-PAN-OS | [5](detections/ready/PaloAlto-PAN-OS/) |  |  |
| PaloAltoCDL | [10](detections/ready/PaloAltoCDL/) |  |  |
| PaloAltoPrismaCloud | [11](detections/ready/PaloAltoPrismaCloud/) |  |  |
| Pathlock_TDnR | [77](detections/ready/Pathlock_TDnR/) |  |  |
| PingFederate | [11](detections/ready/PingFederate/) |  |  |
| PolySwarm | [1](detections/ready/PolySwarm/) | [2](detections/check-first/PolySwarm/) |  |
| Prancer PenSuiteAI Integration | [10](detections/ready/Prancer%20PenSuiteAI%20Integration/) | [1](detections/check-first/Prancer%20PenSuiteAI%20Integration/) |  |
| Privara Unmask | [5](detections/ready/Privara%20Unmask/) |  |  |
| PRODAFT USTA - Account Takeover Prevention | [2](detections/ready/PRODAFT%20USTA%20-%20Account%20Takeover%20Prevention/) |  |  |
| PRODAFT USTA - IoC Threat Intelligence | [3](detections/ready/PRODAFT%20USTA%20-%20IoC%20Threat%20Intelligence/) |  |  |
| PRODAFT USTA - Payment Card Fraud Intelligence |  | [2](detections/check-first/PRODAFT%20USTA%20-%20Payment%20Card%20Fraud%20Intelligence/) |  |
| Proofpoint On demand(POD) Email Security | [10](detections/ready/Proofpoint%20On%20demand(POD)%20Email%20Security/) |  |  |
| ProofPointTap | [2](detections/ready/ProofPointTap/) |  |  |
| Pulse Connect Secure | [2](detections/ready/Pulse%20Connect%20Secure/) |  |  |
| PulumiCloudAuditLogs | [3](detections/ready/PulumiCloudAuditLogs/) |  |  |
| Pure Storage |  | [3](detections/check-first/Pure%20Storage/) |  |
| QCryptonPQCEngine | [6](detections/ready/QCryptonPQCEngine/) |  |  |
| QCryptonPQCProxy | [6](detections/ready/QCryptonPQCProxy/) |  |  |
| QCryptonPQCScanner | [6](detections/ready/QCryptonPQCScanner/) |  |  |
| QCryptonPQCScannerAgent | [6](detections/ready/QCryptonPQCScannerAgent/) |  |  |
| QCryptonPQCVPNOverlay | [5](detections/ready/QCryptonPQCVPNOverlay/) | [1](detections/check-first/QCryptonPQCVPNOverlay/) |  |
| QualysVM | [2](detections/ready/QualysVM/) |  |  |
| Quokka | [1](detections/ready/Quokka/) |  |  |
| Radiflow | [8](detections/ready/Radiflow/) |  |  |
| Recorded Future | [3](detections/ready/Recorded%20Future/) | [5](detections/check-first/Recorded%20Future/) |  |
| Recorded Future Identity |  | [1](detections/check-first/Recorded%20Future%20Identity/) |  |
| Red Canary | [1](detections/ready/Red%20Canary/) |  |  |
| Red Sift | [5](detections/ready/Red%20Sift/) |  |  |
| RedRays SAP Security Findings | [6](detections/ready/RedRays%20SAP%20Security%20Findings/) |  |  |
| RidgeSecurity | [2](detections/ready/RidgeSecurity/) |  |  |
| RSAIDPlus_AdminLogs_Connector | [1](detections/ready/RSAIDPlus_AdminLogs_Connector/) |  |  |
| RubrikSecurityCloud |  | [5](detections/check-first/RubrikSecurityCloud/) |  |
| SailPointIdentityNow | [6](detections/ready/SailPointIdentityNow/) |  |  |
| Salesforce Service Cloud | [3](detections/ready/Salesforce%20Service%20Cloud/) |  |  |
| Samsung Knox Asset Intelligence | [1](detections/ready/Samsung%20Knox%20Asset%20Intelligence/) | [7](detections/check-first/Samsung%20Knox%20Asset%20Intelligence/) |  |
| SAP BTP | [17](detections/ready/SAP%20BTP/) |  |  |
| SAP ETD Cloud | [4](detections/ready/SAP%20ETD%20Cloud/) | [2](detections/check-first/SAP%20ETD%20Cloud/) |  |
| SAP LogServ | [4](detections/ready/SAP%20LogServ/) |  |  |
| SecurityThreatEssentialSolution | [6](detections/ready/SecurityThreatEssentialSolution/) | [1](detections/check-first/SecurityThreatEssentialSolution/) |  |
| Semperis Directory Services Protector | [6](detections/ready/Semperis%20Directory%20Services%20Protector/) | [2](detections/check-first/Semperis%20Directory%20Services%20Protector/) |  |
| SenservaPro | [15](detections/ready/SenservaPro/) |  |  |
| SentinelOne | [11](detections/ready/SentinelOne/) |  |  |
| Silverfort | [20](detections/ready/Silverfort/) |  |  |
| SINEC Security Guard |  | [1](detections/check-first/SINEC%20Security%20Guard/) |  |
| SlackAudit | [8](detections/ready/SlackAudit/) | [1](detections/check-first/SlackAudit/) |  |
| Snowflake | [10](detections/ready/Snowflake/) |  |  |
| SOC Prime CCF | [2](detections/ready/SOC%20Prime%20CCF/) | [1](detections/check-first/SOC%20Prime%20CCF/) |  |
| SOCRadar | [2](detections/ready/SOCRadar/) | [1](detections/check-first/SOCRadar/) |  |
| SonicWall Cloud Secure Edge | [6](detections/ready/SonicWall%20Cloud%20Secure%20Edge/) | [1](detections/check-first/SonicWall%20Cloud%20Secure%20Edge/) |  |
| SonicWall Firewall | [2](detections/ready/SonicWall%20Firewall/) |  |  |
| SonraiSecurity | [9](detections/ready/SonraiSecurity/) |  |  |
| Sophos XG Firewall | [2](detections/ready/Sophos%20XG%20Firewall/) |  |  |
| Speculus Threat Intelligence | [2](detections/ready/Speculus%20Threat%20Intelligence/) | [1](detections/check-first/Speculus%20Threat%20Intelligence/) |  |
| SpyCloud Enterprise Protection | [2](detections/ready/SpyCloud%20Enterprise%20Protection/) |  |  |
| SpyCloud Enterprise Protection CCF | [3](detections/ready/SpyCloud%20Enterprise%20Protection%20CCF/) |  |  |
| Squadra Technologies SecRmm |  | [1](detections/check-first/Squadra%20Technologies%20SecRmm/) |  |
| StealthTalk | [4](detections/ready/StealthTalk/) |  |  |
| StratoSecure | [4](detections/ready/StratoSecure/) | [2](detections/check-first/StratoSecure/) |  |
| Symantec Endpoint Protection | [2](detections/ready/Symantec%20Endpoint%20Protection/) |  |  |
| Symantec VIP | [2](detections/ready/Symantec%20VIP/) |  |  |
| SymantecProxySG | [2](detections/ready/SymantecProxySG/) |  |  |
| SynqlyIntegrationConnector | [1](detections/ready/SynqlyIntegrationConnector/) |  |  |
| Syslog | [6](detections/ready/Syslog/) | [1](detections/check-first/Syslog/) |  |
| TacitRedThreatIntelligence | [2](detections/ready/TacitRedThreatIntelligence/) |  |  |
| Tailscale (CCF) | [24](detections/ready/Tailscale%20(CCF)/) |  |  |
| Tanium | [1](detections/ready/Tanium/) |  |  |
| Tenable App | [12](detections/ready/Tenable%20App/) |  |  |
| TenableAD | [12](detections/ready/TenableAD/) |  |  |
| Theom | [20](detections/ready/Theom/) |  |  |
| ThinkstCanary |  | [1](detections/check-first/ThinkstCanary/) |  |
| Threat Intelligence | [38](detections/ready/Threat%20Intelligence/) | [13](detections/check-first/Threat%20Intelligence/) |  |
| Threat Intelligence (NEW) | [38](detections/ready/Threat%20Intelligence%20(NEW)/) | [14](detections/check-first/Threat%20Intelligence%20(NEW)/) |  |
| ThreatConnect | [5](detections/ready/ThreatConnect/) |  |  |
| Tomcat | [9](detections/ready/Tomcat/) | [1](detections/check-first/Tomcat/) |  |
| Trend Micro Apex One | [10](detections/ready/Trend%20Micro%20Apex%20One/) |  |  |
| Trend Micro Cloud App Security | [10](detections/ready/Trend%20Micro%20Cloud%20App%20Security/) |  |  |
| Trend Micro Vision One | [1](detections/ready/Trend%20Micro%20Vision%20One/) |  |  |
| TrendAI Vision One(CCF) | [1](detections/ready/TrendAI%20Vision%20One(CCF)/) |  |  |
| Ubiquiti UniFi | [10](detections/ready/Ubiquiti%20UniFi/) |  |  |
| UniFi Site Manager (CCF) | [22](detections/ready/UniFi%20Site%20Manager%20(CCF)/) |  |  |
| Uniqkey | [8](detections/ready/Uniqkey/) |  | 1 |
| Utimaco Enterprise Secure Key Manager | [3](detections/ready/Utimaco%20Enterprise%20Secure%20Key%20Manager/) |  |  |
| Vaikora-AzureSecurityCenter |  | [2](detections/check-first/Vaikora-AzureSecurityCenter/) | 1 |
| Vaikora-O365 | [3](detections/ready/Vaikora-O365/) |  |  |
| Vaikora-Sentinel | [3](detections/ready/Vaikora-Sentinel/) |  |  |
| Valence Security |  | [1](detections/check-first/Valence%20Security/) |  |
| ValimailEnforce | [4](detections/ready/ValimailEnforce/) |  |  |
| vArmour Application Controller | [1](detections/ready/vArmour%20Application%20Controller/) |  |  |
| VaronisSaaS | [4](detections/ready/VaronisSaaS/) |  |  |
| Vectra AI Detect | [7](detections/ready/Vectra%20AI%20Detect/) |  |  |
| Vectra XDR | [9](detections/ready/Vectra%20XDR/) |  |  |
| Veeam | [2](detections/ready/Veeam/) | [130](detections/check-first/Veeam/) |  |
| Veritas NetBackup |  | [2](detections/check-first/Veritas%20NetBackup/) |  |
| VersasecCMS | [1](detections/ready/VersasecCMS/) |  |  |
| Visa Threat Intelligence (VTI) | [2](detections/ready/Visa%20Threat%20Intelligence%20(VTI)/) |  |  |
| VMware Carbon Black Cloud | [2](detections/ready/VMware%20Carbon%20Black%20Cloud/) |  |  |
| VMware SD-WAN and SASE | [6](detections/ready/VMware%20SD-WAN%20and%20SASE/) | [8](detections/check-first/VMware%20SD-WAN%20and%20SASE/) |  |
| VMware vCenter | [2](detections/ready/VMware%20vCenter/) |  |  |
| VMWareESXi | [14](detections/ready/VMWareESXi/) |  |  |
| Votiro | [2](detections/ready/Votiro/) |  |  |
| Web Session Essentials | [14](detections/ready/Web%20Session%20Essentials/) | [1](detections/check-first/Web%20Session%20Essentials/) |  |
| Web Shells Threat Protection | [2](detections/ready/Web%20Shells%20Threat%20Protection/) | [1](detections/check-first/Web%20Shells%20Threat%20Protection/) |  |
| Whisper | [7](detections/ready/Whisper/) | [1](detections/check-first/Whisper/) |  |
| WhoisFreaks | [3](detections/ready/WhoisFreaks/) | [1](detections/check-first/WhoisFreaks/) |  |
| WhoisXML API |  | [6](detections/check-first/WhoisXML%20API/) |  |
| Windows Forwarded Events | [4](detections/ready/Windows%20Forwarded%20Events/) |  |  |
| Windows Security Events | [13](detections/ready/Windows%20Security%20Events/) | [8](detections/check-first/Windows%20Security%20Events/) |  |
| Windows Server DNS | [4](detections/ready/Windows%20Server%20DNS/) | [1](detections/check-first/Windows%20Server%20DNS/) |  |
| XBOW | [4](detections/ready/XBOW/) |  |  |
| XposedOrNot | [1](detections/ready/XposedOrNot/) |  |  |
| ZeroFox | [4](detections/ready/ZeroFox/) |  |  |
| ZeroNetworks | [3](detections/ready/ZeroNetworks/) |  |  |
| ZeroTrust(TIC3.0) | [1](detections/ready/ZeroTrust(TIC3.0)/) |  |  |
| Zinc Open Source | [1](detections/ready/Zinc%20Open%20Source/) | [1](detections/check-first/Zinc%20Open%20Source/) |  |
| Zscaler Internet Access | [2](detections/ready/Zscaler%20Internet%20Access/) |  |  |
| Zscaler Private Access (ZPA) | [9](detections/ready/Zscaler%20Private%20Access%20(ZPA)/) | [1](detections/check-first/Zscaler%20Private%20Access%20(ZPA)/) |  |

## Found a problem?

Open an issue with the rule's name and what went wrong. If the original rule is broken, the fix belongs in [Azure-Sentinel](https://github.com/Azure/Azure-Sentinel), and this repository picks it up the following Monday.
