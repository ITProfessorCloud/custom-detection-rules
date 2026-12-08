# IT Professor rule converter: 5 custom detection rules for Microsoft Defender XDR.
# Paste all of it into PowerShell. It tests every rule first, then asks before it creates or changes anything.
# Needs the Graph module once: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
#
# Where the rules go: into the Defender XDR tenant you sign in to (Investigation & response > Hunting > Custom detection rules).
# They are not tied to one workspace. Sentinel tables are read from the primary workspace connected to the Defender portal.
# Several tenants (MSSP)? Run it once per tenant.
# When it finishes it saves a report (a CSV for Excel) of what happened to every rule in your Downloads folder.
& {
$Mode = 'Ask'   # Ask = test, then ask before creating.  TestOnly = never create.  Create = test, then create without asking.

# Optional: once a rule is created (or updated) and switched on in Defender, turn off the Sentinel rule it came from,
# so the same detection doesn't raise two alerts. Needs the Az.Accounts module and Microsoft Sentinel Contributor.
$TurnOffInSentinel = $false

# Switch the rules on as they're created? Leave it empty and the script asks. $true or $false skips the question.
# A new rule checks the last 30 days straight away, so a noisy one alerts at once.
$SwitchOn = ''

# Optional: sign in as an app registration with a certificate instead of yourself, so there's no sign-in prompt at all.
# The app needs the CustomDetection.ReadWrite.All and ThreatHunting.Read.All application permissions, with admin consent.
$AppId = ''; $TenantId = ''; $CertificateThumbprint = ''

$uri = '/beta/security/rules/detectionRules'
function Connect-Cd([string[]]$Need) {
  $ctx = Get-MgContext
  if ($AppId) {
    if (-not $ctx -or $ctx.ClientId -ne $AppId) { Connect-MgGraph -ClientId $AppId -TenantId $TenantId -CertificateThumbprint $CertificateThumbprint -NoWelcome }
    return
  }
  # Signs in only if this PowerShell window isn't already signed in with these permissions.
  if ($ctx -and -not @($Need | Where-Object { $ctx.Scopes -notcontains $_ }).Count) { return }
  # Ask for everything the run may need at once, so there's only one sign-in
  if ($Mode -ne 'TestOnly') { $Need = @($Need + 'CustomDetection.ReadWrite.All' | Sort-Object -Unique) }
  # The Graph module's own sign-in fails in Windows PowerShell 5.1 (it crashes or says "An error occurred when writing to a listener"),
  # so there it signs in with a code instead and hands the token to the module. PowerShell 7 uses the normal sign-in.
  if ($PSVersionTable.PSVersion.Major -ge 6) {
    try { if ($TenantId) { Connect-MgGraph -Scopes $Need -TenantId $TenantId -NoWelcome -ErrorAction Stop } else { Connect-MgGraph -Scopes $Need -NoWelcome -ErrorAction Stop }; return }
    catch { Write-Host "The normal sign-in didn't work ($($_.Exception.Message)). Signing in with a code instead." -ForegroundColor Yellow }
  }
  $tok = Get-CdCodeToken $Need
  Connect-MgGraph -AccessToken (ConvertTo-SecureString $tok -AsPlainText -Force) -NoWelcome
}
# Sign-in with a code (the device code flow) for the Microsoft Graph Command Line Tools app, the same app Connect-MgGraph uses
function Get-CdCodeToken([string[]]$Need) {
  $cid = '14d82eec-204b-4c2f-b7e8-296a70dab67e'; $ten = if ($TenantId) { $TenantId } else { 'organizations' }
  $scope = (@($Need | ForEach-Object { "https://graph.microsoft.com/$_" }) + 'offline_access') -join ' '
  $dc = Invoke-RestMethod -Method POST -Uri "https://login.microsoftonline.com/$ten/oauth2/v2.0/devicecode" -Body @{ client_id = $cid; scope = $scope }
  Write-Host ''
  Write-Host "Sign in: open $($dc.verification_uri) in a browser and enter the code $($dc.user_code)" -ForegroundColor Yellow
  try { Set-Clipboard -Value $dc.user_code; Write-Host '(the code is on your clipboard)' } catch {}
  $end = (Get-Date).AddSeconds([int]$dc.expires_in)
  while ((Get-Date) -lt $end) {
    Start-Sleep -Seconds ([Math]::Max(2, [int]$dc.interval))
    try {
      $t = Invoke-RestMethod -Method POST -Uri "https://login.microsoftonline.com/$ten/oauth2/v2.0/token" -Body @{ grant_type = 'urn:ietf:params:oauth:grant-type:device_code'; client_id = $cid; device_code = $dc.device_code }
      Write-Host 'Signed in.' -ForegroundColor Green
      return $t.access_token
    } catch {
      $e = try { ($_.ErrorDetails.Message | ConvertFrom-Json).error } catch { '' }
      if ($e -eq 'authorization_pending' -or $e -eq 'slow_down') { continue }
      if ($e) { throw "Sign-in failed: $e. If your organisation blocks sign-in with a code, run this script in PowerShell 7 (pwsh) instead." }
      throw
    }
  }
  throw 'The sign-in code expired. Paste the script again.'
}
function Get-CdRules { $all = @(); $next = $uri; while ($next) { $page = Invoke-MgGraphRequest -Method GET -Uri $next -OutputType PSObject; $all += @($page.value); $next = $page.'@odata.nextLink' }; $all }
function Get-CdError($e) { if ($e.ErrorDetails -and $e.ErrorDetails.Message) { $e.ErrorDetails.Message } else { $e.Exception.Message } }
# Runs a query in Advanced Hunting. Defender allows only so many queries a minute, so when it says slow down (429),
# wait as long as it asks (or a bit longer each time) and try again, instead of failing the rule.
function Invoke-CdHunt([string]$Query) {
  $body = @{ Query = $Query } | ConvertTo-Json
  for ($try = 1; ; $try++) {
    try { return Invoke-MgGraphRequest -Method POST -Uri '/v1.0/security/runHuntingQuery' -Body $body -ContentType 'application/json' -OutputType PSObject }
    catch {
      $msg = "$(Get-CdError $_) $($_.Exception.Message)"
      if ($try -ge 6 -or $msg -notmatch '429|TooManyRequests|throttl|Too Many Requests') { throw }
      $wait = 30 * $try; $ra = $_.Exception.Response.Headers.RetryAfter
      if ($ra -and $ra.Delta) { $wait = [Math]::Max(5, [int]$ra.Delta.TotalSeconds) }
      Write-Host "      Defender asked the script to slow down. Waiting $wait seconds, then trying again..." -ForegroundColor DarkYellow
      Start-Sleep -Seconds $wait
    }
  }
}

# The report: one row per rule, saved to Downloads when the script ends (also if it stops early)
function Get-CdDownloads {
  try { $p = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders' -ErrorAction Stop).'{374DE290-123F-4565-9164-39C4925E467B}'; if ($p -and (Test-Path $p)) { return $p } } catch {}
  $p = Join-Path $HOME 'Downloads'; if (Test-Path $p) { return $p }
  (Get-Location).Path
}
$report = [ordered]@{}
function Save-CdReport {
  if (-not $report.Count) { return }
  $file = Join-Path (Get-CdDownloads) ('custom-detections-report-{0:yyyy-MM-dd-HHmmss}.csv' -f (Get-Date))
  $enc = if ($PSVersionTable.PSVersion.Major -ge 6) { 'utf8BOM' } else { 'UTF8' }
  try {
    @($report.Values) | Export-Csv -Path $file -NoTypeInformation -Encoding $enc
    Write-Host ""
    Write-Host "Report saved: $file" -ForegroundColor Cyan
  } catch { Write-Host "Couldn't save the report: $($_.Exception.Message)" -ForegroundColor Yellow }
  Save-CdUndo
}

# The undo script: everything this run changed, so one paste puts it back
$undo = New-Object System.Collections.ArrayList
$undoScript = @'
# IT Professor rule converter: undoes the run of __WHEN__. Paste all of it into PowerShell.
# It lists what it will do and asks first. Rules this run created are switched off (or deleted, if you set
# $Delete = $true), rules it updated get their earlier version back, and Sentinel rules it turned off go back on.
& {
$Delete = $false
$items = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__DATA__')) | ConvertFrom-Json
$items = @($items)
$uri = '/beta/security/rules/detectionRules'
$TenantId = '__TENANT__'   # the tenant the run changed
function Get-CdError($e) { if ($e.ErrorDetails -and $e.ErrorDetails.Message) { $e.ErrorDetails.Message } else { $e.Exception.Message } }
Write-Host 'This will:'
foreach ($i in $items) {
  $what = switch ($i.kind) { 'created' { if ($Delete) { 'Delete the Defender rule' } else { 'Switch off the Defender rule' } } 'updated' { 'Put back the earlier version of the Defender rule' } 'sentinel' { 'Turn the Sentinel rule back on' } }
  Write-Host "  $what  $($i.name)"
}
if ((Read-Host 'Go ahead? Type y for yes') -notmatch '^\s*y(es)?\s*$') { Write-Host 'Nothing was changed.'; return }
if (@($items | Where-Object { $_.kind -ne 'sentinel' }).Count) {
  if (-not (Get-Command Connect-MgGraph -ErrorAction SilentlyContinue)) { Write-Host 'Needs the Microsoft Graph module: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser' -ForegroundColor Yellow; return }
  $ctx = Get-MgContext
  if (-not $ctx -or $ctx.Scopes -notcontains 'CustomDetection.ReadWrite.All') {
    $ok = $false
    if ($PSVersionTable.PSVersion.Major -ge 6) { try { if ($TenantId) { Connect-MgGraph -Scopes 'CustomDetection.ReadWrite.All' -TenantId $TenantId -NoWelcome -ErrorAction Stop } else { Connect-MgGraph -Scopes 'CustomDetection.ReadWrite.All' -NoWelcome -ErrorAction Stop }; $ok = $true } catch {} }
    if (-not $ok) {
      # Windows PowerShell 5.1: the Graph module's own sign-in fails there, so sign in with a code
      $cid = '14d82eec-204b-4c2f-b7e8-296a70dab67e'
      $dc = Invoke-RestMethod -Method POST -Uri "https://login.microsoftonline.com/$(if ($TenantId) { $TenantId } else { 'organizations' })/oauth2/v2.0/devicecode" -Body @{ client_id = $cid; scope = 'https://graph.microsoft.com/CustomDetection.ReadWrite.All offline_access' }
      Write-Host "Sign in: open $($dc.verification_uri) in a browser and enter the code $($dc.user_code)" -ForegroundColor Yellow
      try { Set-Clipboard -Value $dc.user_code; Write-Host '(the code is on your clipboard)' } catch {}
      $tok = $null; $end = (Get-Date).AddSeconds([int]$dc.expires_in)
      while (-not $tok -and (Get-Date) -lt $end) {
        Start-Sleep -Seconds ([Math]::Max(2, [int]$dc.interval))
        try { $tok = (Invoke-RestMethod -Method POST -Uri "https://login.microsoftonline.com/$(if ($TenantId) { $TenantId } else { 'organizations' })/oauth2/v2.0/token" -Body @{ grant_type = 'urn:ietf:params:oauth:grant-type:device_code'; client_id = $cid; device_code = $dc.device_code }).access_token }
        catch { $e = try { ($_.ErrorDetails.Message | ConvertFrom-Json).error } catch { '' }; if ($e -ne 'authorization_pending' -and $e -ne 'slow_down') { Write-Host "Sign-in failed: $e $($_.Exception.Message)" -ForegroundColor Red; return } }
      }
      if (-not $tok) { Write-Host 'The sign-in code expired. Paste the script again.' -ForegroundColor Red; return }
      Connect-MgGraph -AccessToken (ConvertTo-SecureString $tok -AsPlainText -Force) -NoWelcome
    }
  }
}
if (@($items | Where-Object { $_.kind -eq 'sentinel' }).Count) {
  if (-not (Get-Module -ListAvailable Az.Accounts)) { Write-Host 'Turning the Sentinel rules back on needs Az.Accounts: Install-Module Az.Accounts -Scope CurrentUser' -ForegroundColor Yellow }
  else { Import-Module Az.Accounts; if (-not (Get-AzContext)) { Connect-AzAccount | Out-Null } }
}
foreach ($i in $items) {
  try {
    switch ($i.kind) {
      'created' {
        if ($Delete) { Invoke-MgGraphRequest -Method DELETE -Uri "$uri/$($i.id)" | Out-Null; Write-Host "Deleted       $($i.name)" -ForegroundColor Green }
        else { Invoke-MgGraphRequest -Method PATCH -Uri "$uri/$($i.id)" -Body '{"status":"disabled"}' -ContentType 'application/json' | Out-Null; Write-Host "Switched off  $($i.name)" -ForegroundColor Green }
      }
      'updated' {
        $b = $i.before; $body = [ordered]@{ displayName = $b.displayName; queryCondition = @{ queryText = $b.queryCondition.queryText }; detectionAction = $b.detectionAction }
        if ($b.description) { $body.description = $b.description }
        if ($b.status) { $body.status = $b.status }
        $sc = [ordered]@{}; foreach ($k in 'frequency', 'lookback') { if ($b.schedule.$k) { $sc[$k] = $b.schedule.$k } }
        if (-not $sc.Count -and $b.schedule.period) { $sc.period = $b.schedule.period }
        $body.schedule = $sc
        Invoke-MgGraphRequest -Method PATCH -Uri "$uri/$($i.id)" -Body ($body | ConvertTo-Json -Depth 30) -ContentType 'application/json' | Out-Null
        Write-Host "Put back      $($i.name)" -ForegroundColor Green
      }
      'sentinel' {
        $api = 'api-version=2024-03-01'
        $s = (Invoke-AzRestMethod -Method GET -Path "$($i.id)?$api").Content | ConvertFrom-Json
        $s.properties.enabled = $true; $s.properties.PSObject.Properties.Remove('lastModifiedUtc')
        $p = Invoke-AzRestMethod -Method PUT -Path "$($i.id)?$api" -Payload ([ordered]@{ kind = $s.kind; etag = $s.etag; properties = $s.properties } | ConvertTo-Json -Depth 30)
        if ($p.StatusCode -in 200, 201) { Write-Host "Back on       $($i.name) (Sentinel)" -ForegroundColor Green } else { throw "Sentinel said $($p.StatusCode): $($p.Content)" }
      }
    }
  } catch {
    Write-Host "Couldn't undo $($i.name): $(Get-CdError $_)" -ForegroundColor Red
    if ($i.kind -eq 'updated') { Write-Host '      Its earlier version, to restore by hand:'; $i.before | ConvertTo-Json -Depth 30 | Write-Host }
  }
}
}
'@
function Save-CdUndo {
  if (-not $undo.Count) { return }
  $file = Join-Path (Get-CdDownloads) ('undo-custom-detections-{0:yyyy-MM-dd-HHmmss}.ps1' -f (Get-Date))
  try {
    $data = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject @($undo) -Depth 30 -Compress)))
    $ten = try { "$((Get-MgContext).TenantId)" } catch { '' }
    $undoScript.Replace('__WHEN__', (Get-Date -Format 'yyyy-MM-dd HH:mm')).Replace('__TENANT__', $ten).Replace('__DATA__', $data) | Set-Content -Path $file -Encoding UTF8
    $cmd = "Get-Content -Raw '$file' | Invoke-Expression"
    Write-Host "Undo script saved: $file" -ForegroundColor Cyan
    Write-Host "To undo this run, paste this line into PowerShell (it's on your clipboard now): $cmd"
    try { Set-Clipboard -Value $cmd } catch {}
  } catch { Write-Host "Couldn't save the undo script: $($_.Exception.Message)" -ForegroundColor Yellow }
}

# Turning off the Sentinel rule each one came from (only with $TurnOffInSentinel = $true)
$sentinelApi = 'api-version=2024-03-01'
$script:cdIdx = $null; $script:cdAuto = @{}
function Connect-CdAzure {
  if (-not (Get-Module -ListAvailable Az.Accounts)) { Write-Host 'Turning off the Sentinel rules needs the Az.Accounts module once: Install-Module Az.Accounts -Scope CurrentUser. Skipping that step.' -ForegroundColor Yellow; return $false }
  Import-Module Az.Accounts -ErrorAction SilentlyContinue
  if (-not (Get-AzContext)) { Connect-AzAccount | Out-Null }
  [bool](Get-AzContext)
}
function Find-CdSentinelRule($o) {
  if ($o.id) { return $o.id }
  if (-not $o.guid) { return $null }
  # Sentinel's Export has only the rule's GUID, and rules deployed from the same template share it across workspaces.
  # So list the rules of every workspace you can see once, and only act when the GUID is in exactly one of them.
  if ($null -eq $script:cdIdx) {
    $script:cdIdx = @{}
    Write-Host 'Finding the Sentinel rules in the workspaces you can see...'
    $ws = @(); $skip = $null
    do {
      $q = @{ query = "resources | where type =~ 'microsoft.operationalinsights/workspaces' | project id" }
      if ($skip) { $q.options = @{ '$skipToken' = $skip } }
      $r = Invoke-AzRestMethod -Method POST -Path '/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01' -Payload ($q | ConvertTo-Json -Depth 5)
      $page = $r.Content | ConvertFrom-Json; $ws += @($page.data | ForEach-Object { $_.id }); $skip = $page.'$skipToken'
    } while ($skip)
    foreach ($w in $ws) {
      $next = "$w/providers/Microsoft.SecurityInsights/alertRules?$sentinelApi"
      while ($next) {
        $r = Invoke-AzRestMethod -Method GET -Path $next
        if ($r.StatusCode -ne 200) { break }
        $page = $r.Content | ConvertFrom-Json
        foreach ($x in @($page.value)) { $k = "$($x.name)".ToLower(); if (-not $script:cdIdx[$k]) { $script:cdIdx[$k] = @() }; $script:cdIdx[$k] += $x.id }
        $next = if ($page.nextLink) { $page.nextLink -replace '^https://management\.azure\.com', '' } else { $null }
      }
    }
  }
  $hits = @($script:cdIdx["$($o.guid)".ToLower()])
  if ($hits.Count -gt 1) { return "many:$($hits.Count)" }
  if ($hits.Count -eq 1) { return $hits[0] }
  $null
}
function Disable-CdSentinelRule($o) {
  $id = Find-CdSentinelRule $o
  if (-not $id) { return 'Not found in any workspace you can see' }
  if ($id -like 'many:*') { return "Left on: a rule with this ID is in $($id.Substring(5)) workspaces, so the script can't tell which. Use the files from Get-SentinelRules.ps1, which name the workspace, or turn it off yourself" }
  $r = Invoke-AzRestMethod -Method GET -Path "$($id)?$sentinelApi"
  if ($r.StatusCode -ne 200) { return "Couldn't read it ($($r.StatusCode))" }
  $s = $r.Content | ConvertFrom-Json
  if ($s.properties.enabled -eq $false) { return 'Was already off' }
  # An automation rule that runs only on this rule's incidents would stop working, so leave the rule on and say which
  $ws = $id -replace '/providers/Microsoft\.SecurityInsights/.*$', ''
  if (-not $script:cdAuto.ContainsKey($ws)) {
    $list = @(); $next = "$ws/providers/Microsoft.SecurityInsights/automationRules?$sentinelApi"
    while ($next) {
      $a = Invoke-AzRestMethod -Method GET -Path $next
      if ($a.StatusCode -ne 200) { break }
      $page = $a.Content | ConvertFrom-Json; $list += @($page.value)
      $next = if ($page.nextLink) { $page.nextLink -replace '^https://management\.azure\.com', '' } else { $null }
    }
    $script:cdAuto[$ws] = $list
  }
  $key = 'alertrules/' + ($id -split '/')[-1].ToLower() + '"'
  $uses = @($script:cdAuto[$ws] | Where-Object { $_.properties.triggeringLogic.isEnabled -ne $false -and ($_.properties.triggeringLogic | ConvertTo-Json -Depth 30 -Compress).ToLower().Contains($key) } | ForEach-Object { $_.properties.displayName })
  if ($uses.Count) { return "Left on: automation rule '$($uses -join "', '")' runs only on this rule's incidents. Change its conditions, then turn this rule off" }
  $s.properties.enabled = $false
  $s.properties.PSObject.Properties.Remove('lastModifiedUtc')   # read-only: Sentinel refuses the PUT if it's sent back
  $body = [ordered]@{ kind = $s.kind; etag = $s.etag; properties = $s.properties }
  $p = Invoke-AzRestMethod -Method PUT -Path "$($id)?$sentinelApi" -Payload ($body | ConvertTo-Json -Depth 30)
  if ($p.StatusCode -in 200, 201) { $script:cdLastOff = $id; return 'Turned off' }
  "Couldn't turn it off ($($p.StatusCode)): $($p.Content)"
}

$rules = @(
@'
{"id":"privara-unmask-android-malware-sample-with-a-recovered-c2-seen-o","displayName":"Privara Unmask - Android malware sample with a recovered C2 seen on a device (ASIM File Event)","status":"enabled","queryCondition":{"queryText":"let ioc_lookBack = 14d;\nlet dt_lookBack = 1h;\nlet UnmaskSamples = PrivaraUnmaskIndicators_CL\n    | where TimeGenerated > ago(ioc_lookBack)\n    | summarize arg_max(TimeGenerated, *) by IndicatorId\n    | where isnotempty(SampleSHA256)\n    | extend SampleHash = tolower(SampleSHA256)\n    | summarize RecoveredAt = max(TimeGenerated), C2Count = dcount(IndicatorId), LiveC2Count = dcountif(IndicatorId, IsLive), C2List = make_set(Defanged, 10), Family = take_anyif(Family, isnotempty(Family)), SampleFileName = take_any(FileName), PackageName = take_any(PackageName), JobId = take_any(JobId), WebUrl = take_any(WebUrl) by SampleHash;\nlet HashList = toscalar(UnmaskSamples | summarize make_set(SampleHash, 10000));\n_Im_FileEvent\n| where TimeGenerated > ago(dt_lookBack)\n| where isnotempty(TargetFileSHA256)\n| extend SampleHash = tolower(TargetFileSHA256)\n| where SampleHash in (HashList)\n| summarize EventStartTime = min(TimeGenerated), EventEndTime = max(TimeGenerated), EventCount = count(), arg_max(TimeGenerated, EventType, TargetFileName, TargetFilePath, ActorUsername) by SampleHash, DvcHostname\n| join kind=inner UnmaskSamples on SampleHash\n| extend HashAlgorithm = \"SHA256\"\n| extend FamilyText = iff(isempty(Family), \"an unidentified family\", Family)\n| extend C2Summary = strcat(C2Count, \" C2 server(s), \", LiveC2Count, \" live at the check: \", strcat_array(C2List, \", \"))\n| project TimeGenerated, EventStartTime, EventEndTime, EventCount, DvcHostname, ActorUsername, EventType, TargetFileName, TargetFilePath, SampleHash, HashAlgorithm, Family, FamilyText, PackageName, SampleFileName, C2Summary, C2Count, LiveC2Count, JobId, WebUrl, RecoveredAt"},"schedule":{"frequency":"PT1H","lookback":"P14D"},"detectionAction":{"alertTemplate":{"title":"Android malware sample ({{FamilyText}}) seen on {{DvcHostname}}","description":"A file on {{DvcHostname}} has the SHA-256 of an Android sample in which Privara Unmask recovered C2 infrastructure ({{C2Summary}}). Open the analysis from the UnmaskAnalysis custom detail (sign-in required) to see the evidence.","severity":"high","tactics":[{"tactic":"Execution","techniques":[{"technique":"T1204"}]},{"tactic":"CommandAndControl","techniques":[{"technique":"T1105"}]}],"entityMappings":{"files":[{"sha256Column":"SampleHash"}],"hosts":[{"nameColumn":"DvcHostname"}],"accounts":[{"nameColumn":"ActorUsername"}]},"customDetails":{"MalwareFamily":"Family","PackageName":"PackageName","FileName":"TargetFileName","FilePath":"TargetFilePath","C2Servers":"C2Summary","LiveC2Count":"LiveC2Count","UnmaskJobId":"JobId","UnmaskAnalysis":"WebUrl","EventCount":"EventCount","EventStartTime":"EventStartTime","EventEndTime":"EventEndTime"}}},"description":"Detects file events (for example a download or a copy) for an Android package whose SHA-256 matches a sample in which Privara Unmask recovered a command-and-control (C2) server, in an analysis your organization ran in the last 14 days. Samples without a C2 result are not matched. Analytics rules can look back at most 14 days. To match older samples, run the playbook \"Import Privara Unmask C2 to Threat Intelligence\", which also imports each sample hash as a threat intelligence indicator, and use the built-in threat intelligence rules for file hashes. This rule uses [ASIM](https://aka.ms/AboutASIM) and supports any built-in or custom source that supports the ASIM File Event schema, including Microsoft Defender XDR. Without ASIM, replace _Im_FileEvent with DeviceFileEvents (SHA256, DeviceName, InitiatingProcessAccountName)."}
'@,
@'
{"id":"privara-unmask-dns-query-for-a-recovered-android-c2-domain-asim","displayName":"Privara Unmask - DNS query for a recovered Android C2 domain (ASIM DNS)","status":"enabled","queryCondition":{"queryText":"let ioc_lookBack = 14d;\nlet unreachable_lookBack = 7d;\nlet dt_lookBack = 1h;\nlet UnmaskC2 = PrivaraUnmaskIndicators_CL\n    | where TimeGenerated > ago(ioc_lookBack)\n    | summarize arg_max(TimeGenerated, *) by IndicatorId\n    // A URL C2 on a domain (e.g. a Telegram or Pastebin dead-drop page) does not make the whole domain the\n    // attacker's: such indicators are matched only by their exact URL (web session rule), never by host.\n    | where HostType == \"domain\" and Kind != \"url\"\n    | where LivenessState != \"unreachable\" or TimeGenerated > ago(unreachable_lookBack)\n    | extend C2Domain = tolower(trim_end(@\"\\.\", Host))\n    | summarize arg_max(TimeGenerated, Defanged, Kind, IsLive, LivenessState, Confidence, Family, SampleSHA256, FileName, JobId, WebUrl) by C2Domain\n    | project-rename RecoveredAt = TimeGenerated;\nlet C2DomainList = toscalar(UnmaskC2 | summarize make_set(C2Domain, 10000));\n_Im_Dns(starttime = ago(dt_lookBack), domain_has_any = C2DomainList)\n| extend C2Domain = tolower(trim_end(@\"\\.\", DnsQuery))\n| where C2Domain in (C2DomainList)\n| summarize TimeGenerated = max(TimeGenerated), EventStartTime = min(TimeGenerated), EventEndTime = max(TimeGenerated), QueryCount = count() by SrcIpAddr, SrcHostname, C2Domain, Dvc, EventVendor, EventProduct\n| join kind=inner UnmaskC2 on C2Domain\n| extend AlertSeverity = iff(IsLive, \"High\", \"Medium\")\n| extend FamilyText = iff(isempty(Family), \"an unidentified family\", Family)\n| project TimeGenerated, EventStartTime, EventEndTime, QueryCount, SrcIpAddr, SrcHostname, C2Domain, Defanged, Kind, LivenessState, Confidence, Family, FamilyText, SampleSHA256, FileName, JobId, WebUrl, RecoveredAt, Dvc, EventVendor, EventProduct, AlertSeverity"},"schedule":{"frequency":"PT1H","lookback":"P14D"},"detectionAction":{"alertTemplate":{"title":"DNS query from {{SrcIpAddr}} for Android malware C2 {{Defanged}}","description":"{{SrcIpAddr}} looked up {{Defanged}}, which Privara Unmask recovered as the C2 server of an Android malware sample ({{FamilyText}}). Open the analysis from the UnmaskAnalysis custom detail (sign-in required) to see the evidence and liveness check.","severity":"medium","tactics":[{"tactic":"CommandAndControl","techniques":[{"technique":"T1071"}]}],"entityMappings":{"dns":[{"domainNameColumn":"C2Domain"}],"ips":[{"addressColumn":"SrcIpAddr"}],"hosts":[{"nameColumn":"SrcHostname"}]},"customDetails":{"C2Defanged":"Defanged","C2Kind":"Kind","C2Liveness":"LivenessState","C2Confidence":"Confidence","MalwareFamily":"Family","SampleSHA256":"SampleSHA256","SampleFileName":"FileName","UnmaskJobId":"JobId","UnmaskAnalysis":"WebUrl","QueryCount":"QueryCount","EventStartTime":"EventStartTime","EventEndTime":"EventEndTime"}}},"description":"Detects DNS queries for a domain that Privara Unmask recovered as the command-and-control (C2) server of an Android malware sample analysed by your organization in the last 14 days. Only exact domain matches alert (a C2 on a shared platform such as a dynamic DNS name does not match its parent domain). C2 servers that the liveness check found unreachable are only matched for 7 days after the analysis. A C2 that was live at the check raises a High severity alert; any other matching C2 raises a Medium severity alert. This rule uses [ASIM](https://aka.ms/AboutASIM) and supports any built-in or custom source that supports the ASIM DNS schema. Without ASIM, replace _Im_Dns with a source table such as DnsEvents (Name, ClientIP) or DeviceNetworkEvents (RemoteUrl)."}
'@,
@'
{"id":"privara-unmask-network-connection-to-a-recovered-android-c2-ip-a","displayName":"Privara Unmask - Network connection to a recovered Android C2 IP address (ASIM Network Session)","status":"enabled","queryCondition":{"queryText":"let ioc_lookBack = 14d;\nlet unreachable_lookBack = 7d;\nlet dt_lookBack = 1h;\nlet UnmaskC2 = PrivaraUnmaskIndicators_CL\n    | where TimeGenerated > ago(ioc_lookBack)\n    | summarize arg_max(TimeGenerated, *) by IndicatorId\n    | where HostType in (\"ipv4\", \"ipv6\")\n    | where LivenessState != \"unreachable\" or TimeGenerated > ago(unreachable_lookBack)\n    | extend C2Ip = tolower(Host)\n    | project RecoveredAt = TimeGenerated, C2Ip, C2Port = Port, Defanged, Kind, IsLive, LivenessState, Confidence, Family, SampleSHA256, FileName, JobId, WebUrl;\nlet C2IpList = toscalar(UnmaskC2 | summarize make_set(C2Ip, 10000));\n_Im_NetworkSession(starttime = ago(dt_lookBack), dstipaddr_has_any_prefix = C2IpList)\n| where isnotempty(DstIpAddr)\n| extend C2Ip = tolower(DstIpAddr)\n| summarize TimeGenerated = max(TimeGenerated), EventStartTime = min(TimeGenerated), EventEndTime = max(TimeGenerated), SessionCount = count() by SrcIpAddr, SrcHostname, C2Ip, DstPortNumber, Dvc, EventVendor, EventProduct\n| join kind=inner UnmaskC2 on C2Ip\n| where isnull(C2Port) or DstPortNumber == C2Port\n| summarize arg_max(RecoveredAt, *) by SrcIpAddr, SrcHostname, C2Ip, DstPortNumber\n| extend AlertSeverity = iff(IsLive, \"High\", \"Medium\")\n| extend FamilyText = iff(isempty(Family), \"an unidentified family\", Family)\n| project TimeGenerated, EventStartTime, EventEndTime, SessionCount, SrcIpAddr, SrcHostname, C2Ip, DstPortNumber, Defanged, Kind, LivenessState, Confidence, Family, FamilyText, SampleSHA256, FileName, JobId, WebUrl, RecoveredAt, Dvc, EventVendor, EventProduct, AlertSeverity"},"schedule":{"frequency":"PT1H","lookback":"P14D"},"detectionAction":{"alertTemplate":{"title":"Connection from {{SrcIpAddr}} to Android malware C2 {{Defanged}}","description":"{{SrcIpAddr}} opened network sessions to {{Defanged}}, which Privara Unmask recovered as the C2 server of an Android malware sample ({{FamilyText}}). Open the analysis from the UnmaskAnalysis custom detail (sign-in required) to see the evidence and liveness check.","severity":"medium","tactics":[{"tactic":"CommandAndControl","techniques":[{"technique":"T1071"},{"technique":"T1571"}]}],"entityMappings":{"ips":[{"addressColumn":"C2Ip"},{"addressColumn":"SrcIpAddr"}],"hosts":[{"nameColumn":"SrcHostname"}]},"customDetails":{"C2Defanged":"Defanged","C2Kind":"Kind","C2Liveness":"LivenessState","C2Confidence":"Confidence","MalwareFamily":"Family","SampleSHA256":"SampleSHA256","SampleFileName":"FileName","UnmaskJobId":"JobId","UnmaskAnalysis":"WebUrl","DestinationPort":"DstPortNumber","SessionCount":"SessionCount","EventStartTime":"EventStartTime","EventEndTime":"EventEndTime"}}},"description":"Detects network sessions to an IP address that Privara Unmask recovered as the command-and-control (C2) server of an Android malware sample analysed by your organization in the last 14 days. When the C2 has a port, the session must use that port. C2 servers that the liveness check found unreachable are only matched for 7 days after the analysis, because their address may since have been handed to someone else. A C2 that was live at the check raises a High severity alert; any other matching C2 raises a Medium severity alert. This rule uses [ASIM](https://aka.ms/AboutASIM) and supports any built-in or custom source that supports the ASIM Network Session schema. Without ASIM, replace _Im_NetworkSession with a source table such as DeviceNetworkEvents (RemoteIP, RemotePort) or CommonSecurityLog (DestinationIP, DestinationPort)."}
'@,
@'
{"id":"privara-unmask-new-live-android-c2-server-recovered","displayName":"Privara Unmask - New live Android C2 server recovered","status":"enabled","queryCondition":{"queryText":"PrivaraUnmaskIndicators_CL\n| where ingestion_time() > ago(1h)\n| summarize arg_max(TimeGenerated, *) by IndicatorId\n| where IsLive\n| extend C2Ip = iff(HostType in (\"ipv4\", \"ipv6\"), Host, \"\"), C2Domain = iff(HostType == \"domain\", Host, \"\"), HashAlgorithm = \"SHA256\"\n| extend FamilyText = iff(isempty(Family), \"an unidentified family\", Family)\n| project TimeGenerated, Defanged, Kind, C2Ip, C2Domain, Port, LivenessState, LivenessReason, Confidence, EvidenceSource, IntelKnown, Family, FamilyText, SampleSHA256, HashAlgorithm, PackageName, FileName, Label, JobId, WebUrl"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Privara Unmask recovered a live C2 server {{Defanged}} ({{FamilyText}})","description":"Privara Unmask recovered {{Defanged}} as the live C2 server of the Android sample {{FileName}}. This is information about your own analysis, not a detection on your network. Open the analysis from the UnmaskAnalysis custom detail (sign-in required).","severity":"informational","tactics":[{"tactic":"CommandAndControl","techniques":[{"technique":"T1071"}]}],"entityMappings":{"ips":[{"addressColumn":"C2Ip"}],"dns":[{"domainNameColumn":"C2Domain"}],"files":[{"sha256Column":"SampleSHA256"}]},"customDetails":{"C2Defanged":"Defanged","C2Kind":"Kind","C2Port":"Port","C2Confidence":"Confidence","LivenessReason":"LivenessReason","EvidenceSource":"EvidenceSource","KnownToAbuseCh":"IntelKnown","MalwareFamily":"Family","PackageName":"PackageName","SampleFileName":"FileName","SubmissionLabel":"Label","UnmaskJobId":"JobId","UnmaskAnalysis":"WebUrl"}}},"description":"Informational. Raises one alert for each C2 server that was live at the liveness check in a Privara Unmask analysis that finished in the last hour. Use it to track new C2 infrastructure from your own samples, to start a blocking workflow, or to run the enrichment playbook. It does not mean that any device in your organization contacted the C2: the other Privara Unmask rules detect that. The rule uses ingestion time, so a result is reported once even when it arrives late."}
'@,
@'
{"id":"privara-unmask-web-request-to-a-recovered-android-c2-host-asim-w","displayName":"Privara Unmask - Web request to a recovered Android C2 host (ASIM Web Session)","status":"enabled","queryCondition":{"queryText":"let ioc_lookBack = 14d;\nlet unreachable_lookBack = 7d;\nlet dt_lookBack = 1h;\nlet UnmaskC2 = PrivaraUnmaskIndicators_CL\n    | where TimeGenerated > ago(ioc_lookBack)\n    | summarize arg_max(TimeGenerated, *) by IndicatorId\n    | where HostType == \"domain\"\n    | where LivenessState != \"unreachable\" or TimeGenerated > ago(unreachable_lookBack)\n    | extend C2Host = tolower(trim_end(@\"\\.\", Host)), C2Url = iff(Kind == \"url\", trim_start(@\"[a-z][a-z0-9+.-]*://\", tolower(Value)), \"\")\n    | project RecoveredAt = TimeGenerated, C2Host, C2Url, Defanged, Kind, IsLive, LivenessState, Confidence, Family, SampleSHA256, FileName, JobId, WebUrl;\nlet C2HostList = toscalar(UnmaskC2 | summarize make_set(C2Host, 10000));\n_Im_WebSession(starttime = ago(dt_lookBack), url_has_any = C2HostList)\n| where isnotempty(Url)\n| extend RequestedUrl = tolower(Url)\n| extend C2Host = tolower(trim_end(@\"\\.\", extract(@\"^(?:[a-z][a-z0-9+.-]*://)?(?:[^@/]*@)?([^/:?#]+)\", 1, RequestedUrl)))\n| where C2Host in (C2HostList)\n| join kind=inner UnmaskC2 on C2Host\n| extend ExactUrlMatch = isnotempty(C2Url) and trim_start(@\"[a-z][a-z0-9+.-]*://\", RequestedUrl) startswith C2Url\n// A URL C2 (often a dead-drop page on a shared site such as t.me) alerts only on that exact URL, never on the host.\n| where Kind != \"url\" or ExactUrlMatch\n| summarize EventStartTime = min(TimeGenerated), EventEndTime = max(TimeGenerated), RequestCount = count(), ExactUrlMatch = max(toint(ExactUrlMatch)), arg_max(TimeGenerated, RequestedUrl, Defanged, Kind, IsLive, LivenessState, Confidence, Family, SampleSHA256, FileName, JobId, WebUrl, RecoveredAt) by SrcIpAddr, SrcHostname, C2Host\n| extend ExactUrlMatch = ExactUrlMatch == 1\n| extend AlertSeverity = iff(IsLive, \"High\", \"Medium\")\n| extend FamilyText = iff(isempty(Family), \"an unidentified family\", Family)\n| project TimeGenerated, EventStartTime, EventEndTime, RequestCount, SrcIpAddr, SrcHostname, C2Host, RequestedUrl, ExactUrlMatch, Defanged, Kind, LivenessState, Confidence, Family, FamilyText, SampleSHA256, FileName, JobId, WebUrl, RecoveredAt, AlertSeverity"},"schedule":{"frequency":"PT1H","lookback":"P14D"},"detectionAction":{"alertTemplate":{"title":"Web request from {{SrcIpAddr}} to Android malware C2 {{Defanged}}","description":"{{SrcIpAddr}} sent web requests to the host of {{Defanged}}, which Privara Unmask recovered as the C2 server of an Android malware sample ({{FamilyText}}). Open the analysis from the UnmaskAnalysis custom detail (sign-in required) to see the evidence and liveness check.","severity":"medium","tactics":[{"tactic":"CommandAndControl","techniques":[{"technique":"T1071"}]}],"entityMappings":{"urls":[{"addressColumn":"RequestedUrl"}],"dns":[{"domainNameColumn":"C2Host"}],"ips":[{"addressColumn":"SrcIpAddr"}],"hosts":[{"nameColumn":"SrcHostname"}]},"customDetails":{"C2Defanged":"Defanged","C2Kind":"Kind","C2Liveness":"LivenessState","C2Confidence":"Confidence","ExactUrlMatch":"ExactUrlMatch","MalwareFamily":"Family","SampleSHA256":"SampleSHA256","SampleFileName":"FileName","UnmaskJobId":"JobId","UnmaskAnalysis":"WebUrl","RequestCount":"RequestCount","EventStartTime":"EventStartTime","EventEndTime":"EventEndTime"}}},"description":"Detects web requests (proxy, web gateway or firewall URL logs) to a host name that Privara Unmask recovered as the command-and-control (C2) server of an Android malware sample analysed by your organization in the last 14 days. The requested host must match exactly; the custom detail ExactUrlMatch says whether the full C2 URL was requested. C2 servers that the liveness check found unreachable are only matched for 7 days after the analysis. A C2 that was live at the check raises a High severity alert; any other matching C2 raises a Medium severity alert. C2 servers given as an IP address are covered by the network session rule. This rule uses [ASIM](https://aka.ms/AboutASIM) and supports any built-in or custom source that supports the ASIM Web Session schema. Without ASIM, replace _Im_WebSession with a source table such as CommonSecurityLog (RequestURL) or DeviceNetworkEvents (RemoteUrl)."}
'@
)
if ($SwitchOn -eq '' -and $Mode -ne 'TestOnly') { $SwitchOn = (Read-Host "Switch the $($rules.Count) rules on as they're created? A new rule checks the last 30 days straight away, so a noisy one alerts at once. Type y for yes, or press Enter to create them switched off") -match '^\s*y' }
if ($SwitchOn -ne $true) { $rules = @($rules | ForEach-Object { $_.Replace('"status":"enabled"', '"status":"disabled"') }) }
# The tables the rules read, and how many rules read each: name = @(rules, 'defender' or 'sentinel')
$cdTables = @{ 'PrivaraUnmaskIndicators_CL' = @(5, 'sentinel') }
$origin = @{}
# assigned first: Windows PowerShell 5.1 passes a JSON array through the pipeline as one object
$src = @'
[{"ruleId":"privara-unmask-android-malware-sample-with-a-recovered-c2-seen-o","guid":"","id":"","on":true},{"ruleId":"privara-unmask-dns-query-for-a-recovered-android-c2-domain-asim","guid":"","id":"","on":true},{"ruleId":"privara-unmask-network-connection-to-a-recovered-android-c2-ip-a","guid":"","id":"","on":true},{"ruleId":"privara-unmask-new-live-android-c2-server-recovered","guid":"","id":"","on":true},{"ruleId":"privara-unmask-web-request-to-a-recovered-android-c2-host-asim-w","guid":"","id":"","on":true}]
'@ | ConvertFrom-Json
foreach ($o in $src) { $origin[$o.ruleId] = $o }

try {
foreach ($json in $rules) {
  $r0 = $json | ConvertFrom-Json; $o = $origin[$r0.id]
  $report[$r0.id] = [pscustomobject][ordered]@{ Rule = $r0.displayName; Test = 'Not run'; Rows = ''; Problem = ''; Defender = 'Not created'
    'Created as' = $(if ($r0.status -eq 'disabled') { 'Switched off' } else { 'Switched on' }); Sentinel = $(if ($o -and -not $o.on) { 'Was already off' } else { 'Left on' }); 'Defender rule ID' = $r0.id }
}

# 0. Setup check: the Graph module, and whether Advanced Hunting has data in the tables the rules read
if (-not $AppId -and -not (Get-Command Connect-MgGraph -ErrorAction SilentlyContinue)) {
  Write-Host 'This needs the Microsoft Graph module once. Run this, then paste the script again:' -ForegroundColor Yellow
  Write-Host '  Install-Module Microsoft.Graph.Authentication -Scope CurrentUser'
  return
}
Connect-Cd @('ThreatHunting.Read.All')
Write-Host 'Checking your setup...'
$names = @($cdTables.Keys)
$seen = @()
if ($names.Count) {
  # one query for all of them: union isfuzzy skips the tables that don't exist
  $q = 'union isfuzzy=true ' + (($names | ForEach-Object { "($_ | take 1 | project CdTable = '$_')" }) -join ', ')
  try {
    $t = Invoke-CdHunt $q
    $seen = @($t.results | ForEach-Object { $_.CdTable })
  } catch { $seen = $null }   # couldn't tell: each rule's own test below still shows it
}
if ($null -ne $seen) {
  $gone = @($names | Where-Object { $seen -notcontains $_ })
  $sent = @($names | Where-Object { $cdTables[$_][1] -eq 'sentinel' })
  if ($sent.Count -ge 3 -and -not @($sent | Where-Object { $seen -contains $_ }).Count) {
    Write-Host '  None of the Sentinel tables these rules read has data in Advanced Hunting. Usually that means no Sentinel' -ForegroundColor Yellow
    Write-Host '  workspace is connected to the Defender portal, or it isn''t the primary one. Fix that first: the rules that' -ForegroundColor Yellow
    Write-Host '  read them will fail the test. (Defender portal > System > Settings > Microsoft Sentinel > Workspaces)' -ForegroundColor Yellow
    $gone = @($gone | Where-Object { $cdTables[$_][1] -ne 'sentinel' })
  }
  foreach ($g in $gone) {
    $n = $cdTables[$g][0]; $w = if ($n -eq 1) { '1 rule reads it' } else { "$n rules read it" }
    if ($cdTables[$g][1] -eq 'defender') { Write-Host "  No data in $g in the last 30 days ($w). The Defender product that fills it may not be set up or licensed here." -ForegroundColor Yellow }
    else { Write-Host "  No data in $g in the last 30 days ($w). Check its data connector, or the table may be on the Basic or Auxiliary tier, which custom detections can't read." -ForegroundColor Yellow }
  }
  if (-not $gone.Count -and $names.Count) { Write-Host "  All $($names.Count) tables the rules read have data." -ForegroundColor Green }
}
Write-Host ''

# 1. Test: run each query in Advanced Hunting and check it returns every column the rule uses
$ok = @()
foreach ($json in $rules) {
  $rule = $json | ConvertFrom-Json
  $name = $rule.displayName; $row = $report[$rule.id]
  try {
    $t = Invoke-CdHunt $rule.queryCondition.queryText
  } catch {
    $why = Get-CdError $_
    Write-Host "FAIL  $name" -ForegroundColor Red
    Write-Host "      The query doesn't run in Advanced Hunting: $why"
    $row.Test = 'FAIL'; $row.Problem = "The query doesn't run in Advanced Hunting: $why"
    continue
  }
  $cols = @($t.schema | ForEach-Object { $_.name })
  $rows = @($t.results).Count
  $row.Rows = $rows
  # every column the alert maps (users, devices, IPs...), shows as a custom detail or acts on must be in the results
  $da = $rule.detectionAction; $at = $da.alertTemplate; $need = @()
  foreach ($set in @($at.entityMappings, $da.automatedActions)) {
    if ($set) { foreach ($k in $set.PSObject.Properties) { foreach ($m in @($k.Value)) { $need += @($m.PSObject.Properties | Where-Object { $_.Name -like '*Column' } | ForEach-Object { $_.Value }) } } }
  }
  if ($at.customDetails) { $need += @($at.customDetails.PSObject.Properties | ForEach-Object { $_.Value }) }
  $missing = @($need | Sort-Object -Unique | Where-Object { $cols -notcontains $_ })
  $dyn = @([regex]::Matches(($at.title + ' ' + $at.description), '\{\{\s*(\w+)\s*\}\}') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique | Where-Object { $cols -notcontains $_ })
  if ($missing.Count -or $dyn.Count) {
    Write-Host "FAIL  $name" -ForegroundColor Red
    $why = @()
    if ($missing.Count) { $why += "The rule uses $($missing -join ', '), but the results have no column with that name, so Defender would reject it. Keep it in the last project or summarize." }
    if ($dyn.Count) { $why += "The alert text uses {{$($dyn -join '}}, {{')}}, which the results don't have." }
    $why | ForEach-Object { Write-Host "      $_" }
    $row.Test = 'FAIL'; $row.Problem = $why -join ' '
    continue
  }
  $note = if ($cols -notcontains 'TimeGenerated' -and $cols -notcontains 'Timestamp') { ' (no TimeGenerated or Timestamp column, so alerts get the lookback window as their time)' } else { '' }
  Write-Host "PASS  $name  [$rows rows]$note" -ForegroundColor Green
  $row.Test = 'PASS'; $row.Problem = $note.Trim(' ()')
  if ($rows -gt 150) { Write-Host "      Heads up: a run raises at most 150 alerts, and the first run looks back 30 days, so it may fire a lot straight away." -ForegroundColor Yellow }
  $ok += ,@($json, $rule)
}
Write-Host ""
Write-Host "Tested $($rules.Count): $($ok.Count) passed, $($rules.Count - $ok.Count) failed." -ForegroundColor Cyan
if (-not $ok.Count) { return }
if ($Mode -eq 'TestOnly') { Write-Host 'Nothing was created. Set $Mode = ''Ask'' at the top to create the ones that pass.'; return }

# 2. Create the rules that passed, or update them if a rule with the same ID is already there
Connect-Cd @('ThreatHunting.Read.All', 'CustomDetection.ReadWrite.All')
try { $existing = @(Get-CdRules) } catch {
  $why = Get-CdError $_
  if ($why -match '403|Forbidden|Authorization|permission') {
    Write-Host "Your account can't manage custom detections, so nothing was created." -ForegroundColor Red
    Write-Host 'It needs the Security Administrator role, or a Defender XDR (unified RBAC) role with Security settings > Detection tuning (manage).'
  } else { Write-Host "Couldn't read the custom detections in Defender, so nothing was created: $why" -ForegroundColor Red }
  return
}
$upd = @($ok | Where-Object { $id = $_[1].id; @($existing | Where-Object { $_.id -eq $id }).Count }).Count
if ($Mode -eq 'Ask') {
  $what = "create $($ok.Count - $upd) new rule(s)" + $(if ($upd) { " and update $upd that already exist" } else { '' })
  if ($TurnOffInSentinel) { $what += ', then turn off the Sentinel rule each switched-on one came from' }
  $a = Read-Host "Go ahead and $what in Defender? Type y for yes"
  if ($a -notmatch '^\s*y(es)?\s*$') { Write-Host 'Nothing was created.'; return }
}
$az = $false
if ($TurnOffInSentinel) { $az = Connect-CdAzure }
$done = 0
foreach ($pair in $ok) {
  $json = $pair[0]; $rule = $pair[1]; $name = $rule.displayName; $row = $report[$rule.id]
  $same = @($existing | Where-Object { $_.id -eq $rule.id })
  $made = $false
  try {
    if ($same.Count) {
      $patch = $json | ConvertFrom-Json; $patch.PSObject.Properties.Remove('id')
      Invoke-MgGraphRequest -Method PATCH -Uri "$uri/$($rule.id)" -Body ($patch | ConvertTo-Json -Depth 20) -ContentType 'application/json' | Out-Null
      Write-Host "Updated  $name" -ForegroundColor Green
      $row.Defender = 'Updated'
      [void]$undo.Add([ordered]@{ kind = 'updated'; id = $rule.id; name = $name; before = $same[0] })
    } else {
      Invoke-MgGraphRequest -Method POST -Uri $uri -Body $json -ContentType 'application/json' | Out-Null
      Write-Host "Created  $name  (ID $($rule.id))" -ForegroundColor Green
      $row.Defender = 'Created'
      [void]$undo.Add([ordered]@{ kind = 'created'; id = $rule.id; name = $name })
    }
    $done++; $made = $true
  } catch {
    $why = Get-CdError $_
    Write-Host "Defender said no to $name`: $why" -ForegroundColor Red
    $row.Defender = 'Failed'; $row.Problem = "Defender said no: $why"
    # The API sometimes creates the rule even when it returns an error, so look before you retry.
    if (-not $same.Count) {
      Start-Sleep -Seconds 5
      if (@(Get-CdRules | Where-Object { $_.id -eq $rule.id }).Count) { Write-Host "      ...but it was created anyway. Check it in the portal." -ForegroundColor Yellow; $row.Defender = 'Created (after an error, check it)'; $done++; [void]$undo.Add([ordered]@{ kind = 'created'; id = $rule.id; name = $name }) }
    }
  }
  # Only once the Defender rule is in place and switched on, so the detection is never off in both places
  $o = $origin[$rule.id]
  if ($made -and $TurnOffInSentinel -and $o -and $o.on) {
    if ($rule.status -eq 'disabled') { $row.Sentinel = 'Left on (the Defender rule is switched off)' }
    elseif (-not $az) { $row.Sentinel = 'Left on (no Azure sign-in)' }
    else {
      $row.Sentinel = try { Disable-CdSentinelRule $o } catch { "Couldn't turn it off: $(Get-CdError $_)" }
      if ($row.Sentinel -eq 'Turned off') { [void]$undo.Add([ordered]@{ kind = 'sentinel'; id = $script:cdLastOff; name = $name }) }
      $c = if ($row.Sentinel -eq 'Turned off') { 'Green' } else { 'Yellow' }
      Write-Host "         Sentinel: $($row.Sentinel)" -ForegroundColor $c
    }
  }
}
Write-Host ""
Write-Host "Done: $done of $($ok.Count) created or updated." -ForegroundColor Cyan
Write-Host "To group related alerts into incidents, open each rule in the portal: Edit > Incident settings. Graph has no setting for it yet."
} finally { Save-CdReport }
}
