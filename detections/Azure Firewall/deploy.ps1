# IT Professor rule converter: 9 custom detection rules for Microsoft Defender XDR.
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
{"id":"abnormal-port-to-protocol","displayName":"Abnormal Port to Protocol","status":"enabled","queryCondition":{"queryText":"let LearningPeriod = 7d;\nlet RunTime = 1h;\nlet StartLearningPeriod = LearningPeriod + RunTime;\nlet DetectionWindowStart = ago(RunTime);\nlet LearningPortToProtocol1 =  (AzureDiagnostics\n| where TimeGenerated between (ago(StartLearningPeriod) .. ago(RunTime))\n| where OperationName == \"AzureFirewallApplicationRuleLog\"\n| extend msg_s= column_ifexists('msg_s',Message)\n| parse msg_s with Protocol \" request from \" SourceIp \":\" SourcePort:int \" to \" Fqdn \":\" DestinationPort:int \".\" *\n| where isnotempty(DestinationPort)\n| summarize LearningTimeCount = count() by LearningTimeDstPort = DestinationPort, LearningTimeProtocol = Protocol, SourceIp, Fqdn);\nlet LearningPortToProtocol2 = (AZFWNetworkRule\n| where TimeGenerated between (ago(StartLearningPeriod) .. ago(RunTime))\n| where isnotempty(DestinationPort)\n| extend Fqdn = DestinationIp\n| summarize LearningTimeCount = count() by LearningTimeDstPort = DestinationPort, LearningTimeProtocol = Protocol, SourceIp, Fqdn);\nlet LearningPortToProtocol3 = (AZFWApplicationRule\n| where TimeGenerated between (ago(StartLearningPeriod) .. ago(RunTime))\n| where isnotempty(DestinationPort)\n| summarize LearningTimeCount = count() by LearningTimeDstPort = DestinationPort, LearningTimeProtocol = Protocol, SourceIp, Fqdn);\nlet AlertTimePortToProtocol1 = (AzureDiagnostics\n| where TimeGenerated between (DetectionWindowStart .. now())\n| where OperationName == \"AzureFirewallApplicationRuleLog\"\n| extend msg_s= column_ifexists('msg_s',Message)\n| parse msg_s with Protocol \" request from \" SourceIp \":\" SourcePort \" to \" Fqdn \":\" DestinationPort:int \".\" *\n| where isnotempty(DestinationPort)\n| summarize AlertTimeCount = count() by AlertTimeDstPort = DestinationPort, AlertTimeProtocol = Protocol);\nlet AlertTimePortToProtocol2 = (AZFWNetworkRule\n| where TimeGenerated between (DetectionWindowStart .. now())\n| where isnotempty(DestinationPort)\n| extend Fqdn = DestinationIp\n| summarize AlertTimeCount = count() by AlertTimeDstPort = DestinationPort, AlertTimeProtocol = Protocol);\nlet AlertTimePortToProtocol3 = (AZFWApplicationRule\n| where TimeGenerated between (DetectionWindowStart .. now())\n| where isnotempty(DestinationPort)\n| summarize AlertTimeCount = count() by AlertTimeDstPort = DestinationPort, AlertTimeProtocol = Protocol);\n(union isfuzzy=true \n(AlertTimePortToProtocol1 \n| join kind=leftouter (LearningPortToProtocol1) on $left.AlertTimeDstPort == $right.LearningTimeDstPort\n| where LearningTimeProtocol != AlertTimeProtocol),\n(AlertTimePortToProtocol2 \n| join kind=leftanti (LearningPortToProtocol2) on $left.AlertTimeDstPort == $right.LearningTimeDstPort, $left.AlertTimeProtocol == $right.LearningTimeProtocol),\n(AlertTimePortToProtocol3 \n| join kind=leftouter (LearningPortToProtocol3) on $left.AlertTimeDstPort == $right.LearningTimeDstPort\n| where LearningTimeProtocol != AlertTimeProtocol))"},"schedule":{"frequency":"PT1H","lookback":"P8D"},"detectionAction":{"alertTemplate":{"title":"Abnormal Port to Protocol Communication Detected from {{SourceIp}} to {{Fqdn}}","description":"Communication was observed over port {{AlertTimeDstPort}} using protocol AlertTimeProtocol, which is different from the protocol observed during the learning period. This could indicate potential malicious activity such as C2 communication or data exfiltration.","severity":"medium","tactics":[{"tactic":"Exfiltration","techniques":[{"technique":"T1041"}]},{"tactic":"CommandAndControl","techniques":[{"technique":"T1571"},{"technique":"T1572"}]},{"tactic":"DefenseEvasion"}],"entityMappings":{"ips":[{"addressColumn":"SourceIp"}],"urls":[{"addressColumn":"Fqdn"}]},"customDetails":{"AbnormalPort":"AlertTimeDstPort","NetworkProtocol":"AlertTimeProtocol"}}},"description":"Identifies communication for well known protocol over a non-standard port based on learning period activity. This can indicate malicious communication (C2) or exfiltration by attackers trying to communicate over known ports (22:SSH, 80:HTTP) but dont use the known protocol headers to match the port number. Configurable Parameters: - Learning period time - learning period for protocol learning in days. Default is set to 7."}
'@,
@'
{"id":"ddos-attack-detected","displayName":"DDoS attack detected","status":"enabled","queryCondition":{"queryText":"let TimeWindow   = 90d;    \nlet HitThreshold = 10;\nlet MinSeverity  = 2;\nlet EnableCategoryFilter    = true;\nlet EnableDescriptionFilter = false;\nlet EnableActionFilter      = false;\nlet CategoriesOfInterest = dynamic([\n    \"Attempted Denial of Service\",\n    \"Denial of Service\",\n    \"Detection of a Denial of Service Attack\"\n]);\nlet DescriptionsOfInterest = dynamic([\n    \"attempted-dos\",\n    \"successful-dos\",\n    \"denial-of-service\"\n]);\nlet MatchActions = dynamic([\"Deny\", \"alert\"]);\nAZFWIdpsSignature\n| where TimeGenerated >= ago(TimeWindow)\n| where Severity >= MinSeverity\n| where (EnableCategoryFilter == false) or (Category has_any (CategoriesOfInterest))\n| where (EnableDescriptionFilter == false) or (Description has_any (DescriptionsOfInterest))\n| where (EnableActionFilter == false) or (Action in~ (MatchActions))\n| summarize\n    TimeGenerated = max(TimeGenerated), StartTime   = min(TimeGenerated),\n    EndTime     = max(TimeGenerated),\n    TotalHits   = count(),\n    MaxSeverity = max(Severity),\n    Actions     = make_set(Action, 5),\n    Signatures  = make_set(SignatureId, 20),\n    Description = make_set(substring(tostring(Description), 0, 120), 3)\n    by SourceIp, ThreatCategory = Category\n| where TotalHits >= HitThreshold\n| project\n    TimeGenerated, StartTime,\n    EndTime,\n    SourceIp,\n    ThreatCategory,\n    TotalHits,\n    MaxSeverity,\n    Actions,\n    Signatures,\n    Description\n| order by MaxSeverity desc, TotalHits desc"},"schedule":{"frequency":"PT1H","lookback":"P1D"},"detectionAction":{"alertTemplate":{"title":"DDoS attack detected","description":"Identifies DDoS attack in Azure Firewall IDPS logs.","severity":"high","tactics":[{"tactic":"Impact","techniques":[{"technique":"T1498"}]}],"entityMappings":{"ips":[{"addressColumn":"SourceIp"}]}}},"description":"Identifies DDoS attack in Azure Firewall IDPS logs."}
'@,
@'
{"id":"elevation-of-privilege-attempt-detected","displayName":"Elevation of Privilege attempt detected","status":"enabled","queryCondition":{"queryText":"let TimeWindow   = 90d;    // How far back to look \nlet HitThreshold = 10;     // Minimum hits to alert per SourceIp + Category\nlet MinSeverity  = 1;      // Set Minimum Severity\n// Feature flags for optional filters\nlet EnableCategoryFilter    = true;   // Filter 1\nlet EnableDescriptionFilter = false;  // Filter 2\nlet EnableActionFilter      = false;  // Filter 3\n// Filter 1: Categories of interest\nlet CategoriesOfInterest = dynamic([\n    \"Attempted User Privilege Gain\",\n    \"Unsuccessful User Privilege Gain\",\n    \"Successful User Privilege Gain\",\n    \"Attempted Administrator Privilege Gain\",\n    \"Successful Administrator Privilege Gain\"\n]);\n// Filter 2: Descriptions of interest\nlet DescriptionsOfInterest = dynamic([\n    \"attempted-user\",\n    \"unsuccessful-user\",\n    \"successful-user\",\n    \"attempted-admin\",\n    \"successful-admin\"\n]);\n// Filter 3: Action match\nlet MatchActions = dynamic([\"Deny\", \"alert\"]);\nAZFWIdpsSignature\n| where TimeGenerated >= ago(TimeWindow)\n| where Severity >= MinSeverity\n// Filter 1: Category filter (optional)\n| where (EnableCategoryFilter == false) or (Category has_any (CategoriesOfInterest))\n// Filter 2: Description filter (optional)\n| where (EnableDescriptionFilter == false) or (Description has_any (DescriptionsOfInterest))\n// Filter 3: Action filter (optional)\n| where (EnableActionFilter == false) or (Action in~ (MatchActions))\n| summarize\n    TimeGenerated = max(TimeGenerated), StartTime   = min(TimeGenerated),\n    EndTime     = max(TimeGenerated),\n    TotalHits   = count(),\n    MaxSeverity = max(Severity),\n    Actions     = make_set(Action, 5),\n    Signatures  = make_set(SignatureId, 20),\n    Description = make_set(substring(tostring(Description), 0, 120), 3)\n    by SourceIp, ThreatCategory = Category\n| where TotalHits >= HitThreshold\n| project\n    TimeGenerated, StartTime,\n    EndTime,\n    SourceIp,\n    ThreatCategory,\n    TotalHits,\n    MaxSeverity,\n    Actions,\n    Signatures,\n    Description\n| order by MaxSeverity desc, TotalHits desc"},"schedule":{"frequency":"PT1H","lookback":"P1D"},"detectionAction":{"alertTemplate":{"title":"Elevation of Privilege attempt detected","description":"Identifies Elevation of Privilege attempt Azure Firewall IDPS logs.","severity":"high","tactics":[{"tactic":"InitialAccess","techniques":[{"technique":"T1078"}]},{"tactic":"CredentialAccess","techniques":[{"technique":"T1110"}]}],"entityMappings":{"ips":[{"addressColumn":"SourceIp"}]}}},"description":"Identifies Elevation of Privilege attempt Azure Firewall IDPS logs."}
'@,
@'
{"id":"high-severity-malicious-activity-detected","displayName":"High severity malicious activity detected","status":"enabled","queryCondition":{"queryText":"let TimeWindow   = 90d;    // How far back to look \nlet HitThreshold = 10;     // Minimum hits to alert per SourceIp + Category\nlet MinSeverity  = 1;      // Set Minimum Severity\nlet EnableCategoryFilter    = true;   // Filter 1: use CategoriesOfInterest\nlet EnableDescriptionFilter = false;  // Filter 2: use DescriptionsOfInterest\nlet EnableActionFilter      = false;  // Filter 3: use MatchActions\nlet CategoriesOfInterest    = dynamic([\n    \"Targeted Malicious Activity was Detected\",\n    \"Exploit Kit Activity Detected\",\n    \"Domain Observed Used for C2 Detected\",\n    \"Successful Credential Theft Detected\",\n    \"Malware Command and Control Activity Detected\",\n    \"Executable code was detected\",\n    \"A Network Trojan was detected\"\n]);\nlet DescriptionsOfInterest  = dynamic([\n    \"targeted-activity\",\n    \"exploit-kit\",\n    \"domain-c2\",\n    \"credential-theft\",\n    \"command-and-control\",\n    \"shellcode-detect\",\n    \"trojan-activity\"\n]);\nlet MatchActions = dynamic([\"Deny\", \"alert\"]);\nAZFWIdpsSignature\n| where TimeGenerated >= ago(TimeWindow)\n| where Severity >= MinSeverity\n// Filter 1: Category filter (optional)\n| where (EnableCategoryFilter == false) or (Category has_any (CategoriesOfInterest))\n// Filter 2: Description filter (optional)\n| where (EnableDescriptionFilter == false) or (Description has_any (DescriptionsOfInterest))\n// Filter 3: Action filter (optional)\n| where (EnableActionFilter == false) or (Action in~ (MatchActions))\n| summarize\n    TimeGenerated = max(TimeGenerated), StartTime   = min(TimeGenerated),\n    EndTime     = max(TimeGenerated),\n    TotalHits   = count(),\n    MaxSeverity = max(Severity),\n    Actions     = make_set(Action, 5),\n    Signatures  = make_set(SignatureId, 20),\n    Description = make_set(substring(tostring(Description), 0, 120), 3)\n    by SourceIp, ThreatCategory = Category\n| where TotalHits >= HitThreshold\n| project\n    TimeGenerated, StartTime,\n    EndTime,\n    SourceIp,\n    ThreatCategory,\n    TotalHits,\n    MaxSeverity,\n    Actions,\n    Signatures,\n    Description\n| order by MaxSeverity desc, TotalHits desc"},"schedule":{"frequency":"PT1H","lookback":"P1D"},"detectionAction":{"alertTemplate":{"title":"High severity malicious activity detected","description":"Identifies high severity malicious activity in Azure Firewall IDPS logs.","severity":"high","tactics":[{"tactic":"InitialAccess","techniques":[{"technique":"T1190"}]},{"tactic":"Exfiltration","techniques":[{"technique":"T1041"}]},{"tactic":"CredentialAccess","techniques":[{"technique":"T1003"}]},{"tactic":"CommandAndControl"},{"tactic":"Execution","techniques":[{"technique":"T1204"}]}],"entityMappings":{"ips":[{"addressColumn":"SourceIp"}]}}},"description":"Identifies high severity malicious activity in Azure Firewall IDPS logs."}
'@,
@'
{"id":"medium-severity-malicious-activity-detected","displayName":"Medium severity malicious activity detected","status":"enabled","queryCondition":{"queryText":"let TimeWindow   = 90d;    \nlet HitThreshold = 10;\nlet MinSeverity  = 2;\nlet EnableCategoryFilter    = true;\nlet EnableDescriptionFilter = false;\nlet EnableActionFilter      = false;\nlet CategoriesOfInterest = dynamic([\n    \"Possibly Unwanted Program Detected\",\n    \"Possible Social Engineering Attempted\",\n    \"Crypto Currency Mining Activity Detected\",\n    \"A suspicious filename was detected\",\n    \"A system call was detected\"\n]);\nlet DescriptionsOfInterest = dynamic([\n    \"pup-activity\",\n    \"social-engineering\",\n    \"coin-mining\",\n    \"suspicious-filename-detect\",\n    \"system-call-detect\"\n]);\nlet MatchActions = dynamic([\"Deny\", \"alert\"]);\nAZFWIdpsSignature\n| where TimeGenerated >= ago(TimeWindow)\n| where Severity >= MinSeverity\n| where (EnableCategoryFilter == false) or (Category has_any (CategoriesOfInterest))\n| where (EnableDescriptionFilter == false) or (Description has_any (DescriptionsOfInterest))\n| where (EnableActionFilter == false) or (Action in~ (MatchActions))\n| summarize\n    TimeGenerated = max(TimeGenerated), StartTime   = min(TimeGenerated),\n    EndTime     = max(TimeGenerated),\n    TotalHits   = count(),\n    MaxSeverity = max(Severity),\n    Actions     = make_set(Action, 5),\n    Signatures  = make_set(SignatureId, 20),\n    Description = make_set(substring(tostring(Description), 0, 120), 3)\n    by SourceIp, ThreatCategory = Category\n| where TotalHits >= HitThreshold\n| project\n    TimeGenerated, StartTime,\n    EndTime,\n    SourceIp,\n    ThreatCategory,\n    TotalHits,\n    MaxSeverity,\n    Actions,\n    Signatures,\n    Description\n| order by MaxSeverity desc, TotalHits desc"},"schedule":{"frequency":"PT1H","lookback":"P1D"},"detectionAction":{"alertTemplate":{"title":"Medium severity malicious activity detected","description":"Identifies medium severity malicious activity in Azure Firewall IDPS logs.","severity":"medium","tactics":[{"tactic":"InitialAccess"},{"tactic":"Execution","techniques":[{"technique":"T1204"}]},{"tactic":"DefenseEvasion","techniques":[{"technique":"T1036"}]},{"tactic":"Impact","techniques":[{"technique":"T1496"}]}],"entityMappings":{"ips":[{"addressColumn":"SourceIp"}]}}},"description":"Identifies medium severity malicious activity in Azure Firewall IDPS logs."}
'@,
@'
{"id":"port-scan","displayName":"Port Scan","status":"enabled","queryCondition":{"queryText":"let MinimumDifferentPortsThreshold = 100;\nlet BinTime = 30s;\n// Exclude known benign scanner IPs in your environment to reduce noise\nlet KnownScannerIPs = dynamic([]); \nunion isfuzzy=true(\nAZFWApplicationRule | where TimeGenerated > ago(1d)\n| where SourceIp !in (KnownScannerIPs)\n| summarize AlertTimedCountPortsInBinTime = dcount(DestinationPort) by SourceIp, bin(TimeGenerated, BinTime), Fqdn\n| where AlertTimedCountPortsInBinTime > MinimumDifferentPortsThreshold),\n(AZFWNetworkRule | where TimeGenerated > ago(1d)\n| where SourceIp !in (KnownScannerIPs)\n| extend Fqdn = DestinationIp\n| summarize AlertTimedCountPortsInBinTime = dcount(DestinationPort) by SourceIp, bin(TimeGenerated, BinTime), Fqdn\n| where AlertTimedCountPortsInBinTime > MinimumDifferentPortsThreshold),\n(AzureDiagnostics | where TimeGenerated > ago(1d)\n| where OperationName == \"AzureFirewallApplicationRuleLog\" or OperationName == \"AzureFirewallNetworkRuleLog\"\n| parse msg_s with * \"from \" SourceIp \":\" SourcePort:int \" to \" Fqdn \":\" DestinationPort:int *\n| where isnotempty(Fqdn) and isnotempty(SourceIp)\n| where SourceIp !in (KnownScannerIPs) \n| summarize AlertTimedCountPortsInBinTime = dcount(DestinationPort) by SourceIp, bin(TimeGenerated, BinTime), Fqdn\n| where AlertTimedCountPortsInBinTime > MinimumDifferentPortsThreshold)"},"schedule":{"frequency":"P1D","lookback":"P30D"},"detectionAction":{"alertTemplate":{"title":"Port Scan Detected from {{SourceIp}}","description":"Source IP {{SourceIp}} has scanned {{AlertTimedCountPortsInBinTime}} different ports within a short time frame, which may indicate reconnaissance activity.","severity":"medium","tactics":[{"tactic":"Discovery","techniques":[{"technique":"T1046"}]},{"tactic":"Reconnaissance","techniques":[{"technique":"T1595","subTechniques":["T1595.001"]}]}],"entityMappings":{"ips":[{"addressColumn":"SourceIp"}],"urls":[{"addressColumn":"Fqdn"}]}}},"description":"Identifies a source IP scanning multiple open ports on Azure Firewall. This can indicate malicious scanning of ports by an attacker, trying to reveal open ports in the organization that can be compromised for initial access. Configurable Parameters: - Port scan time - the time range to look for multiple ports scanned. Default is set to 30 seconds. - Minimum different ports threshold - alert only if more than this number of ports scanned. Default is set to 100."}
'@,
@'
{"id":"port-sweep","displayName":"Port Sweep","status":"enabled","queryCondition":{"queryText":"let MinimumDifferentHostsThreshold = 200;\nlet ExcludedPorts = dynamic([80 , 443]);\nlet BinTime = 30s;\nunion isfuzzy=true(\nAZFWApplicationRule\n| where DestinationPort !in (ExcludedPorts)\n| summarize AlertTimedCountHostsInBinTime = make_set(Fqdn) by SourceIp, bin(TimeGenerated, BinTime), DestinationPort\n| where array_length(AlertTimedCountHostsInBinTime) > MinimumDifferentHostsThreshold\n| mv-expand Fqdn = AlertTimedCountHostsInBinTime),\n(AZFWNetworkRule\n| extend Fqdn = DestinationIp\n| where DestinationPort !in (ExcludedPorts)\n| summarize AlertTimedCountHostsInBinTime = make_set(Fqdn) by SourceIp, bin(TimeGenerated, BinTime), DestinationPort\n| where array_length(AlertTimedCountHostsInBinTime) > MinimumDifferentHostsThreshold\n| mv-expand Fqdn = AlertTimedCountHostsInBinTime),\n(AzureDiagnostics\n| where OperationName == \"AzureFirewallApplicationRuleLog\" or OperationName == \"AzureFirewallNetworkRuleLog\"\n| parse msg_s with * \"from \" SourceIp \":\" SourcePort:int \" to \" Fqdn \":\" DestinationPort:int \". \" * \"Action: \" Action \".\" *\n| where DestinationPort !in (ExcludedPorts)\n| where isnotempty(Fqdn) and isnotempty(SourceIp) and isnotempty(DestinationPort)\n| summarize AlertTimedCountHostsInBinTime = make_set(Fqdn) by SourceIp, bin(TimeGenerated, BinTime), DestinationPort\n| where array_length(AlertTimedCountHostsInBinTime) > MinimumDifferentHostsThreshold\n| mv-expand Fqdn = AlertTimedCountHostsInBinTime)\n| project bin(TimeGenerated, BinTime), SourceIp, DestinationPort, AlertTimedCountHostsInBinTime, Fqdn\n| extend TimeGenerated = todatetime(BinTime)"},"schedule":{"frequency":"PT1H","lookback":"P1D"},"detectionAction":{"alertTemplate":{"title":"Port Sweep Detected from {{SourceIp}} on Port {{DestinationPort}}","description":"Source IP {{SourceIp}} has scanned {{AlertTimedCountHostsInBinTime}} different hosts on port {{DestinationPort}} within a short time frame, which may indicate reconnaissance activity.","severity":"medium","tactics":[{"tactic":"Discovery","techniques":[{"technique":"T1046"}]},{"tactic":"Reconnaissance","techniques":[{"technique":"T1595","subTechniques":["T1595.001"]}]}],"entityMappings":{"ips":[{"addressColumn":"SourceIp"}],"urls":[{"addressColumn":"Fqdn"}]},"customDetails":{"DestinationPort":"DestinationPort"}}},"description":"Identifies a source IP scanning same open ports on the Azure Firewall IPs. This can indicate malicious scanning of port by an attacker, trying to reveal IPs with specific ports open in the organization. The ports can be compromised by attackers for initial access, most often by exploiting vulnerability. Configurable Parameters: - Port sweep time - the time range to look for multiple hosts scanned. Default is set to 30 seconds. - Minimum different hosts threshold - alert only if more than this number of hosts scanned. Default is set to 200."}
'@,
@'
{"id":"several-deny-actions-registered","displayName":"Several deny actions registered","status":"enabled","queryCondition":{"queryText":"let threshold = 2;\nunion isfuzzy=true(\nAZFWApplicationRule | where TimeGenerated > ago(1h)\n| where Action == \"Deny\"\n| summarize StartTime = min(TimeGenerated), count() by SourceIp, Fqdn, Action, Protocol\n| where count_ >= threshold),\n(AZFWNetworkRule | where TimeGenerated > ago(1h)\n| where Action == \"Deny\"\n| extend Fqdn = DestinationIp\n| summarize StartTime = min(TimeGenerated), count_ = dcount(DestinationPort), Protocols = make_set(Protocol) by SourceIp, Fqdn, Action\n| where count_ >= threshold\n| extend Protocol = strcat_array(Protocols, \"/\")),\n(AZFWFlowTrace\n| where Action == \"Deny\"\n| extend Fqdn = DestinationIp\n| summarize StartTime = min(TimeGenerated), count() by SourceIp, Fqdn, Action, Protocol\n| where count_ >= threshold),\n(AZFWIdpsSignature | where TimeGenerated > ago(1h)\n| where Action == \"Deny\"\n| extend Fqdn = DestinationIp\n| summarize StartTime = min(TimeGenerated), count() by SourceIp, Fqdn, Action, Protocol\n| where count_ >= threshold),\n(AzureDiagnostics | where TimeGenerated > ago(1h)\n| where OperationName in (\"AzureFirewallApplicationRuleLog\",\"AzureFirewallNetworkRuleLog\")\n| extend msg_s_replaced0 = replace(@\"\\s\\s\",@\" \",msg_s)\n| extend msg_s_replaced1 = replace(@\"\\.\\s\",@\" \",msg_s_replaced0)\n| extend msg_a = split(msg_s_replaced1,\" \")\n| extend srcAddr_a = split(msg_a[3],\":\") , destAddr_a = split(msg_a[5],\":\")\n| extend Protocol = tostring(msg_a[0]), SourceIp = tostring(srcAddr_a[0]), srcPort = tostring(srcAddr_a[1]), DestinationIp = tostring(destAddr_a[0]), destPort = tostring(destAddr_a[1]), Action = tostring(msg_a[7])\n| where Action == \"Deny\"\n| extend Fqdn = iff(DestinationIp matches regex \"\\\\d+\\\\.\\\\d+\\\\.\\\\d+\\\\.\\\\d+\",\"\",DestinationIp)\n| summarize StartTime = min(TimeGenerated), count() by SourceIp, Fqdn, Action, Protocol\n| where count_ >= threshold)"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Multiple Deny Actions Detected from {{SourceIp}} to {{Fqdn}}","description":"Source IP {{SourceIp}} has triggered multiple deny actions to destination {{Fqdn}} using protocol {{Protocol}}, which may indicate malicious activity such as lateral movement or reconnaissance.","severity":"medium","tactics":[{"tactic":"Discovery","techniques":[{"technique":"T1046"}]},{"tactic":"LateralMovement","techniques":[{"technique":"T1210"}]},{"tactic":"CommandAndControl","techniques":[{"technique":"T1071"}]}],"entityMappings":{"ips":[{"addressColumn":"SourceIp"}],"urls":[{"addressColumn":"Fqdn"}]},"customDetails":{"NetworkProtocol":"Protocol"}}},"description":"Identifies attack pattern when attacker tries to move, or scan, from resource to resource on the network and creates an incident when a source has more than 1 registered deny action in Azure Firewall."}
'@,
@'
{"id":"web-application-attack-detected","displayName":"Web Application attack detected","status":"enabled","queryCondition":{"queryText":"let TimeWindow   = 90d;    \nlet HitThreshold = 10;     \nlet MinSeverity  = 2;\nlet EnableCategoryFilter    = true;\nlet EnableDescriptionFilter = false;\nlet EnableActionFilter      = false;\nlet CategoriesOfInterest = dynamic([\n    \"access to a potentially vulnerable web application\",\n    \"Web Application Attack\"\n]);\nlet DescriptionsOfInterest = dynamic([\n    \"web-application-activity\",\n    \"web-application-attack\"\n]);\nlet MatchActions = dynamic([\"Deny\", \"alert\"]);\nAZFWIdpsSignature\n| where TimeGenerated >= ago(TimeWindow)\n| where Severity >= MinSeverity\n| where (EnableCategoryFilter == false) or (Category has_any (CategoriesOfInterest))\n| where (EnableDescriptionFilter == false) or (Description has_any (DescriptionsOfInterest))\n| where (EnableActionFilter == false) or (Action in~ (MatchActions))\n| summarize\n    TimeGenerated = max(TimeGenerated), StartTime   = min(TimeGenerated),\n    EndTime     = max(TimeGenerated),\n    TotalHits   = count(),\n    MaxSeverity = max(Severity),\n    Actions     = make_set(Action, 5),\n    Signatures  = make_set(SignatureId, 20),\n    Description = make_set(substring(tostring(Description), 0, 120), 3)\n    by SourceIp, ThreatCategory = Category\n| where TotalHits >= HitThreshold\n| project\n    TimeGenerated, StartTime,\n    EndTime,\n    SourceIp,\n    ThreatCategory,\n    TotalHits,\n    MaxSeverity,\n    Actions,\n    Signatures,\n    Description\n| order by MaxSeverity desc, TotalHits desc"},"schedule":{"frequency":"PT1H","lookback":"P1D"},"detectionAction":{"alertTemplate":{"title":"Web Application attack detected","description":"Identifies Web application attack in Azure Firewall IDPS logs.","severity":"high","tactics":[{"tactic":"InitialAccess","techniques":[{"technique":"T1190"}]}],"entityMappings":{"ips":[{"addressColumn":"SourceIp"}]}}},"description":"Identifies Web application attack in Azure Firewall IDPS logs."}
'@
)
if ($SwitchOn -eq '' -and $Mode -ne 'TestOnly') { $SwitchOn = (Read-Host "Switch the $($rules.Count) rules on as they're created? A new rule checks the last 30 days straight away, so a noisy one alerts at once. Type y for yes, or press Enter to create them switched off") -match '^\s*y' }
if ($SwitchOn -ne $true) { $rules = @($rules | ForEach-Object { $_.Replace('"status":"enabled"', '"status":"disabled"') }) }
# The tables the rules read, and how many rules read each: name = @(rules, 'defender' or 'sentinel')
$cdTables = @{ 'AZFWApplicationRule' = @(4, 'sentinel'); 'AZFWIdpsSignature' = @(6, 'sentinel'); 'AZFWNetworkRule' = @(4, 'sentinel'); 'AzureDiagnostics' = @(4, 'sentinel') }
$origin = @{}
# assigned first: Windows PowerShell 5.1 passes a JSON array through the pipeline as one object
$src = @'
[{"ruleId":"abnormal-port-to-protocol","guid":"","id":"","on":true},{"ruleId":"ddos-attack-detected","guid":"","id":"","on":true},{"ruleId":"elevation-of-privilege-attempt-detected","guid":"","id":"","on":true},{"ruleId":"high-severity-malicious-activity-detected","guid":"","id":"","on":true},{"ruleId":"medium-severity-malicious-activity-detected","guid":"","id":"","on":true},{"ruleId":"port-scan","guid":"","id":"","on":true},{"ruleId":"port-sweep","guid":"","id":"","on":true},{"ruleId":"several-deny-actions-registered","guid":"","id":"","on":true},{"ruleId":"web-application-attack-detected","guid":"","id":"","on":true}]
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
