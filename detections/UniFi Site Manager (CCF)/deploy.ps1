# IT Professor rule converter: 22 custom detection rules for Microsoft Defender XDR.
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
{"id":"unifi-site-manager-console-firmware-likely-security-relevant","displayName":"UniFi Site Manager: Console firmware likely security-relevant","status":"enabled","queryCondition":{"queryText":"// Detects consoles/gateways with a major-or-minor firmware Version gap vs the available release.\n// Patch-level gaps (e.g. 5.1.11 -> 5.1.12) are excluded - covered by FirmwareUpdateAvailable at Low severity.\nUnifi_SiteManager_Devices_CL\n| where TimeGenerated > ago(6h)\n| summarize arg_max(TimeGenerated, *) by Id\n| where IsConsole == true\n| where FirmwareStatus == \"updateAvailable\"\n| where isnotempty(Version) and isnotempty(UpdateAvailable)\n| extend\n    currentMajor = toint(extract(@\"^(\\d+)\\.\", 1, Version)),\n    currentMinor = toint(extract(@\"^\\d+\\.(\\d+)\", 1, Version)),\n    availableMajor = toint(extract(@\"^(\\d+)\\.\", 1, UpdateAvailable)),\n    availableMinor = toint(extract(@\"^\\d+\\.(\\d+)\", 1, UpdateAvailable))\n| where isnotnull(currentMajor) and isnotnull(availableMajor)\n| where (availableMajor > currentMajor) or (availableMajor == currentMajor and availableMinor > currentMinor)\n| extend GapType = iff(availableMajor > currentMajor, \"major\", \"minor\")\n| extend\n    TimeGenerated = now(),\n    Activity = strcat('Console ', Name, ' running ', Version, ' - likely security-relevant ', GapType, ' update available to ', UpdateAvailable)\n| project\n    TimeGenerated,\n    DeviceId = Id,\n    DeviceName = Name,\n    Model = Model,\n    ProductLine = ProductLine,\n    CurrentVersion = Version,\n    AvailableVersion = UpdateAvailable,\n    GapType,\n    Activity"},"schedule":{"frequency":"PT3H","lookback":"PT12H"},"detectionAction":{"alertTemplate":{"title":"UniFi Site Manager: Console firmware likely security-relevant","description":"Identifies UniFi console / gateway devices (UDM, Cloud Key, USG, UXG, gateway) running firmware behind a major or minor version of the available release. Major/minor firmware jumps on consoles routinely include security advisory fixes (e.g. UniFi Security Advisory Bulletins). Patch-level updates are excluded since those are typically minor non-security bug fixes covered by the lower-severity FirmwareUpdateAvailable rule.","severity":"high","tactics":[{"tactic":"InitialAccess","techniques":[{"technique":"T1190"}]}],"entityMappings":{"hosts":[{"nameColumn":"DeviceName","netBiosNameColumn":"DeviceId"}]}}},"description":"Identifies UniFi console / gateway devices (UDM, Cloud Key, USG, UXG, gateway) running firmware behind a major or minor version of the available release. Major/minor firmware jumps on consoles routinely include security advisory fixes (e.g. UniFi Security Advisory Bulletins). Patch-level updates are excluded since those are typically minor non-security bug fixes covered by the lower-severity FirmwareUpdateAvailable rule."}
'@,
@'
{"id":"unifi-site-manager-controller-connection-state-change","displayName":"UniFi Site Manager: Controller Connection State Change","status":"enabled","queryCondition":{"queryText":"// UniFi Controller Connection State Change Detection\n// Only fire when LastConnectionStateChange has changed since the prior 15-min cycle\n// to avoid 4-5 alerts per actual state change (rule runs every 15m, change visible for 1h).\nlet prev = Unifi_SiteManager_Hosts_CL\n    | where TimeGenerated between (ago(30m) .. ago(15m))\n    | summarize arg_max(TimeGenerated, *) by Id\n    | project id_s = Id, prevChange = todatetime(LastConnectionStateChange);\nUnifi_SiteManager_Hosts_CL\n| where TimeGenerated > ago(15m)\n| where isnotempty(LastConnectionStateChange)\n| summarize arg_max(TimeGenerated, *) by Id\n| extend\n    ConnectionChange = todatetime(LastConnectionStateChange),\n    id_s = Id\n| join kind=leftouter prev on id_s\n| where ConnectionChange != prevChange or isnull(prevChange)\n| where ConnectionChange > ago(30m)\n| extend\n    HostTypeDisplay = case(\n        HostType == \"ucore\", \"UniFi OS Console\",\n        HostType == \"uck\", \"Cloud Key\",\n        HostType == \"uckp\", \"Cloud Key+\",\n        HostType == \"udm\", \"Dream Machine\",\n        HostType == \"udmpro\", \"Dream Machine Pro\",\n        HostType == \"udmse\", \"Dream Machine SE\",\n        HostType == \"self-hosted\", \"Self-Hosted\",\n        HostType\n    )\n| project\n    TimeGenerated,\n    ConnectionChangeTime = ConnectionChange,\n    PreviousChangeTime = prevChange,\n    HostId = Id,\n    HostType = HostType,\n    HostTypeDisplay,\n    IPAddress = IpAddress,\n    IsBlocked = IsBlocked,\n    IsOwner = Owner"},"schedule":{"frequency":"PT15M","lookback":"PT1H"},"detectionAction":{"alertTemplate":{"title":"UniFi Site Manager: Controller Connection State Change","description":"Identifies when a UniFi controller (Cloud Key, Dream Machine, etc.) experiences a connection state change, which may indicate a network outage, power loss, or device failure.","severity":"medium","tactics":[{"tactic":"Impact","techniques":[{"technique":"T1489"}]},{"tactic":"CommandAndControl","techniques":[{"technique":"T1071"}]}],"entityMappings":{"ips":[{"addressColumn":"IPAddress"}]}}},"description":"Identifies when a UniFi controller (Cloud Key, Dream Machine, etc.) experiences a connection state change, which may indicate a network outage, power loss, or device failure."}
'@,
@'
{"id":"unifi-site-manager-data-connector-health","displayName":"UniFi Site Manager: Data Connector Health","status":"enabled","queryCondition":{"queryText":"// UniFi Data Connector Health Monitoring\nlet StaleThreshold = 30;\nlet DevicesHealth = Unifi_SiteManager_Devices_CL\n| where TimeGenerated > ago(2h)\n| summarize LastReceived = max(TimeGenerated)\n| extend TableName = \"Unifi_SiteManager_Devices_CL\", TableDisplay = \"Devices\";\nlet HostsHealth = Unifi_SiteManager_Hosts_CL\n| where TimeGenerated > ago(2h)\n| summarize LastReceived = max(TimeGenerated)\n| extend TableName = \"Unifi_SiteManager_Hosts_CL\", TableDisplay = \"Hosts\";\nlet SitesHealth = Unifi_SiteManager_Sites_CL\n| where TimeGenerated > ago(2h)\n| summarize LastReceived = max(TimeGenerated)\n| extend TableName = \"Unifi_SiteManager_Sites_CL\", TableDisplay = \"Sites\";\nlet ISPHealth = Unifi_SiteManager_ISPMetrics_CL\n| where TimeGenerated > ago(2h)\n| summarize LastReceived = max(TimeGenerated)\n| extend TableName = \"Unifi_SiteManager_ISPMetrics_CL\", TableDisplay = \"ISP Metrics\";\nunion DevicesHealth, HostsHealth, SitesHealth, ISPHealth\n| extend \n    MinutesSinceData = datetime_diff('minute', now(), LastReceived),\n    Status = case(\n        datetime_diff('minute', now(), LastReceived) <= 15, \"Healthy\",\n        datetime_diff('minute', now(), LastReceived) <= 30, \"Delayed\",\n        datetime_diff('minute', now(), LastReceived) <= 60, \"Stale\",\n        \"Critical\"\n    )\n| where MinutesSinceData >= StaleThreshold\n| extend TimeGenerated = now()\n| project\n    TimeGenerated,\n    TableName,\n    TableDisplay,\n    LastReceived,\n    MinutesSinceData,\n    Status"},"schedule":{"frequency":"PT15M","lookback":"PT2H"},"detectionAction":{"alertTemplate":{"title":"UniFi Site Manager: Data Connector Health","description":"Identifies when UniFi Site Manager data connectors stop sending data, ensuring visibility into the UniFi estate is maintained.","severity":"medium","tactics":[{"tactic":"DefenseEvasion","techniques":[{"technique":"T1562"}]}],"entityMappings":{"cloudApplications":[{"nameColumn":"TableDisplay"}]}}},"description":"Identifies when UniFi Site Manager data connectors stop sending data, ensuring visibility into the UniFi estate is maintained."}
'@,
@'
{"id":"unifi-site-manager-device-offline","displayName":"UniFi Site Manager: Device Offline","status":"enabled","queryCondition":{"queryText":"// UniFi Device Offline Detection\nUnifi_SiteManager_Devices_CL\n| where TimeGenerated > ago(1h)\n| summarize arg_max(TimeGenerated, *) by Id\n| where Status == \"offline\"\n| extend OfflineMinutes = datetime_diff('minute', now(), TimeGenerated)\n| where OfflineMinutes >= 10\n| extend\n    DeviceName = coalesce(Name, \"Unnamed\"),\n    DeviceId = Id,\n    Model = Model,\n    IPAddress = Ip,\n    MACAddress = Mac,\n    ProductLine = ProductLine,\n    FirmwareVersion = Version\n| extend HostName = DeviceName\n| project\n    TimeGenerated,\n    DeviceName,\n    DeviceId,\n    Model,\n    IPAddress,\n    MACAddress,\n    ProductLine,\n    Status = Status,\n    OfflineMinutes,\n    FirmwareVersion,\n    HostName"},"schedule":{"frequency":"PT15M","lookback":"PT1H"},"detectionAction":{"alertTemplate":{"title":"UniFi Site Manager: Device Offline","description":"Identifies when a UniFi device transitions to offline status, which may indicate a network outage, power loss, or hardware failure requiring attention.","severity":"medium","tactics":[{"tactic":"Impact","techniques":[{"technique":"T1489"}]}],"entityMappings":{"hosts":[{"nameColumn":"HostName"}],"ips":[{"addressColumn":"IPAddress"}]}}},"description":"Identifies when a UniFi device transitions to offline status, which may indicate a network outage, power loss, or hardware failure requiring attention."}
'@,
@'
{"id":"unifi-site-manager-external-wan-ip-changed","displayName":"UniFi Site Manager: External WAN IP changed","status":"enabled","queryCondition":{"queryText":"Unifi_SiteManager_Sites_CL\n      | where TimeGenerated > ago(1h)\n      | extend SiteName = tostring(Meta.name),\n               currentIp = tostring(SiteStatistics.wans.WAN.externalIp)\n      | where isnotempty(currentIp)\n      | summarize DistinctIps = make_set(currentIp), arg_max(TimeGenerated, currentIp) by SiteId, SiteName\n      | where array_length(DistinctIps) > 1\n      | extend Activity = strcat('WAN IP changed; observed: ', tostring(DistinctIps))\n      | project TimeGenerated, SiteId, SiteName, Activity, CurrentIp = currentIp, ObservedIps = DistinctIps"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"UniFi Site Manager: External WAN IP changed","description":"Identifies when a site reports more than one distinct WAN external IP within an hour, which may indicate ISP DHCP refresh, WAN reconfiguration, or routing hijack.","severity":"high","tactics":[{"tactic":"Reconnaissance","techniques":[{"technique":"T1590"}]}],"entityMappings":{"ips":[{"addressColumn":"CurrentIp"}],"hosts":[{"nameColumn":"SiteName"}]}}},"description":"Identifies when a site reports more than one distinct WAN external IP within an hour, which may indicate ISP DHCP refresh, WAN reconfiguration, or routing hijack."}
'@,
@'
{"id":"unifi-site-manager-firmware-update-available","displayName":"UniFi Site Manager: Firmware Update Available","status":"enabled","queryCondition":{"queryText":"Unifi_SiteManager_Devices_CL\n| where TimeGenerated > ago(1d)\n| summarize arg_max(TimeGenerated, *) by Id\n| where isnotempty(UpdateAvailable)\n| extend DeviceDetail = strcat(coalesce(Name, \"Unnamed\"), \" (\", Model, \") \", Version, \" -> \", UpdateAvailable, \" @\", Ip)\n| summarize\n    TimeGenerated = max(TimeGenerated), DevicesNeedingUpdate = count(),\n    DeviceList = make_list(DeviceDetail),\n    Models = make_set(Model),\n    ProductLines = make_set(ProductLine)\n| where DevicesNeedingUpdate >= 1\n| extend\n    TimeGenerated = now(),\n    AffectedModels = strcat_array(Models, \", \"),\n    AffectedProductLines = strcat_array(ProductLines, \", \"),\n    DeviceListString = strcat_array(DeviceList, \"; \")\n| extend Activity = strcat(DevicesNeedingUpdate, ' device(s) have firmware updates available: ', AffectedModels)\n| project\n    TimeGenerated,\n    DevicesNeedingUpdate,\n    AffectedModels,\n    AffectedProductLines,\n    Activity,\n    DeviceListString"},"schedule":{"frequency":"P1D","lookback":"P30D"},"detectionAction":{"alertTemplate":{"title":"UniFi Site Manager: Firmware Update Available","description":"Identifies UniFi devices with firmware updates available. Keeping firmware patched is critical as updates often include security vulnerability fixes.","severity":"low","tactics":[{"tactic":"InitialAccess","techniques":[{"technique":"T1190"}]}],"entityMappings":{"cloudApplications":[{"nameColumn":"AffectedProductLines"}]}}},"description":"Identifies UniFi devices with firmware updates available. Keeping firmware patched is critical as updates often include security vulnerability fixes."}
'@,
@'
{"id":"unifi-site-manager-ips-signature-count-dropped-50","displayName":"UniFi Site Manager: IPS signature count dropped >50%","status":"enabled","queryCondition":{"queryText":"Unifi_SiteManager_Sites_CL\n      | where TimeGenerated > ago(7d)\n| extend rulesCount = toint(SiteStatistics.gateway.ipsSignature.rulesCount)\n      | where isnotnull(rulesCount)\n      | summarize MaxCount = max(rulesCount), arg_max(TimeGenerated, rulesCount) by SiteId, SiteName\n      | where MaxCount > 100 and toreal(rulesCount) / MaxCount < 0.5\n      | extend DropPct = round(100.0 * (1 - toreal(rulesCount) / MaxCount), 1)\n      | extend Activity = strcat('IPS rules dropped to ', rulesCount, ' (from ', MaxCount, ', -', DropPct, '%)')\n      | project TimeGenerated, SiteId, SiteName, Activity, CurrentRules = rulesCount, PeakRules = MaxCount, DropPct"},"schedule":{"frequency":"PT6H","lookback":"P7D"},"detectionAction":{"alertTemplate":{"title":"UniFi Site Manager: IPS signature count dropped >50%","description":"Identifies when the IPS signature ruleset count drops by more than half versus the 7-day maximum, indicating broken threat-intel feeds or rollback.","severity":"medium","tactics":[{"tactic":"DefenseEvasion","techniques":[{"technique":"T1562"}]}],"entityMappings":{"hosts":[{"nameColumn":"SiteId","dnsDomainColumn":"SiteName"}]}}},"description":"Identifies when the IPS signature ruleset count drops by more than half versus the 7-day maximum, indicating broken threat-intel feeds or rollback."}
'@,
@'
{"id":"unifi-site-manager-ips-ids-disabled-or-misconfigured","displayName":"UniFi Site Manager: IPS/IDS disabled or misconfigured","status":"enabled","queryCondition":{"queryText":"let prev = Unifi_SiteManager_Sites_CL\n    | where TimeGenerated between (ago(30m) .. ago(15m))\n    | summarize arg_max(TimeGenerated, *) by tostring(SiteId)\n    | project siteId_s = tostring(SiteId), prevIpsMode = IpsMode, prevInspection = InspectionState;\nUnifi_SiteManager_Sites_CL\n| where TimeGenerated > ago(15m)\n| summarize arg_max(TimeGenerated, *) by tostring(SiteId)\n| extend siteId_s = tostring(SiteId)\n| join kind=inner prev on siteId_s\n| where (IpsMode != 'ips' and prevIpsMode == 'ips')\n     or (InspectionState != 'on' and prevInspection == 'on')\n| extend Activity = strcat('Threat protection degraded - IpsMode: ', prevIpsMode, ' -> ', IpsMode, ', inspection: ', prevInspection, ' -> ', InspectionState)\n| project TimeGenerated, SiteId, SiteName, Activity, prevIpsMode, IpsMode, prevInspection, InspectionState"},"schedule":{"frequency":"PT15M","lookback":"PT45M"},"detectionAction":{"alertTemplate":{"title":"UniFi Site Manager: IPS/IDS disabled or misconfigured","description":"Identifies when a UniFi gateway threat-protection state transitions away from the expected IPS-active mode, which may indicate admin action or attacker tampering.","severity":"high","tactics":[{"tactic":"DefenseEvasion","techniques":[{"technique":"T1562"}]}],"entityMappings":{"hosts":[{"nameColumn":"SiteId","dnsDomainColumn":"SiteName"}]}}},"description":"Identifies when a UniFi gateway threat-protection state transitions away from the expected IPS-active mode, which may indicate admin action or attacker tampering."}
'@,
@'
{"id":"unifi-site-manager-isp-downtime","displayName":"UniFi Site Manager: ISP Downtime","status":"enabled","queryCondition":{"queryText":"// UniFi ISP Downtime Detection\nlet MinDowntimeSeconds = 60;\nUnifi_SiteManager_ISPMetrics_CL\n| where TimeGenerated > ago(30m)\n| mv-expand period = Periods\n| extend\n    metricTime = todatetime(period.metricTime),\n    downtime = toint(period.data.wan.downtime),\n    uptime = todouble(period.data.wan.uptime),\n    ispName = tostring(period.data.wan.ispName),\n    ispAsn = tostring(period.data.wan.ispAsn)\n// De-duplicate Periods: each poll returns the same hour buckets, so collapse to latest value per metricTime\n| summarize arg_max(TimeGenerated, downtime, uptime, ispAsn) by tostring(SiteId), ispName, metricTime\n| where metricTime > ago(30m)\n| where downtime > 0\n| summarize\n    TimeGenerated = max(TimeGenerated), TotalDowntimeSeconds = sum(downtime),\n    EventCount = count(),\n    AvgUptime = round(avg(uptime), 2),\n    FirstSeen = min(metricTime),\n    LastSeen = max(metricTime)\n    by SiteId, ispName, ispAsn\n| where TotalDowntimeSeconds >= MinDowntimeSeconds\n| extend\n    TimeGenerated = now(),\n    DowntimeMinutes = round(TotalDowntimeSeconds / 60.0, 2)\n| project\n    TimeGenerated,\n    SiteId = SiteId,\n    ISPName = ispName,\n    ISPAsn = ispAsn,\n    TotalDowntimeSeconds,\n    DowntimeMinutes,\n    AvgUptimePct = AvgUptime,\n    EventCount,\n    FirstSeen,\n    LastSeen"},"schedule":{"frequency":"PT15M","lookback":"PT30M"},"detectionAction":{"alertTemplate":{"title":"UniFi Site Manager: ISP Downtime","description":"Identifies when the ISP connection experiences downtime, impacting business operations and requiring documentation for SLA purposes.","severity":"high","tactics":[{"tactic":"Impact","techniques":[{"technique":"T1489"},{"technique":"T1499"}]}],"entityMappings":{"hosts":[{"nameColumn":"SiteId"}],"cloudApplications":[{"nameColumn":"ISPName"}]}}},"description":"Identifies when the ISP connection experiences downtime, impacting business operations and requiring documentation for SLA purposes."}
'@,
@'
{"id":"unifi-site-manager-isp-high-latency","displayName":"UniFi Site Manager: ISP High Latency","status":"enabled","queryCondition":{"queryText":"// UniFi ISP High Latency Detection\nlet AvgLatencyThreshold = 200;\nlet MaxLatencyThreshold = 1000;\nlet SustainedPeriodCount = 2;\nUnifi_SiteManager_ISPMetrics_CL\n| where TimeGenerated > ago(30m)\n| mv-expand period = Periods\n| extend\n    metricTime = todatetime(period.metricTime),\n    avgLatency = toint(period.data.wan.avgLatency),\n    maxLatency = toint(period.data.wan.maxLatency),\n    ispName = tostring(period.data.wan.ispName),\n    ispAsn = tostring(period.data.wan.ispAsn)\n// De-duplicate Periods: each poll returns the same hour buckets, so collapse to latest value per metricTime\n| summarize arg_max(TimeGenerated, avgLatency, maxLatency, ispAsn) by tostring(SiteId), ispName, metricTime\n| where metricTime > ago(30m)\n| where avgLatency > AvgLatencyThreshold or maxLatency > MaxLatencyThreshold\n| summarize\n    TimeGenerated = max(TimeGenerated), EventCount = count(),\n    AvgLatency = avg(avgLatency),\n    MaxLatency = max(maxLatency),\n    FirstSeen = min(metricTime),\n    LastSeen = max(metricTime)\n    by SiteId, ispName, ispAsn\n| where EventCount >= SustainedPeriodCount\n| extend \n    TimeGenerated = now(),\n    AvgLatencyRounded = round(AvgLatency, 1)\n| project\n    TimeGenerated,\n    SiteId = SiteId,\n    ISPName = ispName,\n    ISPAsn = ispAsn,\n    AvgLatencyMs = AvgLatencyRounded,\n    MaxLatencyMs = MaxLatency,\n    EventCount,\n    FirstSeen,\n    LastSeen"},"schedule":{"frequency":"PT15M","lookback":"PT30M"},"detectionAction":{"alertTemplate":{"title":"UniFi Site Manager: ISP High Latency","description":"Identifies when ISP latency exceeds acceptable thresholds, impacting VoIP quality, video conferencing, and overall application performance.","severity":"medium","tactics":[{"tactic":"Impact","techniques":[{"technique":"T1498"},{"technique":"T1499"}]}],"entityMappings":{"hosts":[{"nameColumn":"SiteId"}],"cloudApplications":[{"nameColumn":"ISPName"}]}}},"description":"Identifies when ISP latency exceeds acceptable thresholds, impacting VoIP quality, video conferencing, and overall application performance."}
'@,
@'
{"id":"unifi-site-manager-isp-packet-loss","displayName":"UniFi Site Manager: ISP Packet Loss","status":"enabled","queryCondition":{"queryText":"// UniFi ISP Packet Loss Detection\nlet PacketLossThreshold = 5;\nlet MinTotalPacketLoss = 10;\nUnifi_SiteManager_ISPMetrics_CL\n| where TimeGenerated > ago(30m)\n| mv-expand period = Periods\n| extend\n    metricTime = todatetime(period.metricTime),\n    packetLoss = toint(period.data.wan.packetLoss),\n    ispName = tostring(period.data.wan.ispName),\n    ispAsn = tostring(period.data.wan.ispAsn),\n    avgLatency = toint(period.data.wan.avgLatency)\n// De-duplicate Periods: each poll returns the same hour buckets, so collapse to latest value per metricTime\n| summarize arg_max(TimeGenerated, packetLoss, avgLatency, ispAsn) by tostring(SiteId), ispName, metricTime\n| where metricTime > ago(30m)\n| where packetLoss >= PacketLossThreshold\n| summarize\n    TimeGenerated = max(TimeGenerated), TotalPacketLoss = sum(packetLoss),\n    EventCount = count(),\n    AvgLatency = avg(avgLatency),\n    FirstSeen = min(metricTime),\n    LastSeen = max(metricTime)\n    by SiteId, ispName, ispAsn\n| where TotalPacketLoss >= MinTotalPacketLoss\n| extend TimeGenerated = now()\n| project\n    TimeGenerated,\n    SiteId = SiteId,\n    ISPName = ispName,\n    ISPAsn = ispAsn,\n    TotalPacketLoss,\n    EventCount,\n    AvgLatencyMs = round(AvgLatency, 1),\n    FirstSeen,\n    LastSeen"},"schedule":{"frequency":"PT15M","lookback":"PT30M"},"detectionAction":{"alertTemplate":{"title":"UniFi Site Manager: ISP Packet Loss","description":"Identifies when WAN packet loss occurs. Even small loss percentages can significantly degrade VoIP calls and video conferencing quality.","severity":"medium","tactics":[{"tactic":"Impact","techniques":[{"technique":"T1498"},{"technique":"T1499"}]}],"entityMappings":{"hosts":[{"nameColumn":"SiteId"}],"cloudApplications":[{"nameColumn":"ISPName"}]}}},"description":"Identifies when WAN packet loss occurs. Even small loss percentages can significantly degrade VoIP calls and video conferencing quality."}
'@,
@'
{"id":"unifi-site-manager-isp-sla-breach","displayName":"UniFi Site Manager: ISP SLA Breach","status":"enabled","queryCondition":{"queryText":"// UniFi ISP SLA Breach Detection\nlet SLAThreshold = 99.9;\nUnifi_SiteManager_ISPMetrics_CL\n| where TimeGenerated > ago(1h)\n| mv-expand period = Periods\n| extend\n    metricTime = todatetime(period.metricTime),\n    uptime = todouble(period.data.wan.uptime),\n    downtime = toint(period.data.wan.downtime),\n    ispName = tostring(period.data.wan.ispName),\n    ispAsn = tostring(period.data.wan.ispAsn),\n    siteIdStr = tostring(SiteId)\n// De-duplicate Periods: each poll returns the same hour buckets, so collapse to latest value per metricTime\n| summarize arg_max(TimeGenerated, uptime, downtime, ispAsn) by siteIdStr, ispName, metricTime\n| where metricTime > ago(1h)\n| summarize\n    TimeGenerated = max(TimeGenerated), AvgUptime = round(avg(uptime), 3),\n    MinUptime = round(min(uptime), 3),\n    TotalDowntimeSeconds = sum(downtime),\n    MeasurementCount = count()\n    by SiteId = siteIdStr, ispName, ispAsn\n| where AvgUptime < SLAThreshold\n| extend \n    TimeGenerated = now(),\n    SLATarget = SLAThreshold,\n    UptimeGap = round(SLAThreshold - AvgUptime, 3)\n| project\n    TimeGenerated,\n    SiteId = SiteId,\n    ISPName = ispName,\n    ISPAsn = ispAsn,\n    AvgUptimePct = AvgUptime,\n    MinUptimePct = MinUptime,\n    SLATargetPct = SLATarget,\n    UptimeGapPct = UptimeGap,\n    TotalDowntimeSeconds,\n    MeasurementCount"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"UniFi Site Manager: ISP SLA Breach","description":"Identifies when ISP uptime falls below the SLA threshold. Useful for tracking SLA compliance and supporting ISP accountability conversations.","severity":"medium","tactics":[{"tactic":"Impact","techniques":[{"technique":"T1499"}]}],"entityMappings":{"hosts":[{"nameColumn":"SiteId"}],"cloudApplications":[{"nameColumn":"ISPName"}]}}},"description":"Identifies when ISP uptime falls below the SLA threshold. Useful for tracking SLA compliance and supporting ISP accountability conversations."}
'@,
@'
{"id":"unifi-site-manager-multiple-devices-offline","displayName":"UniFi Site Manager: Multiple Devices Offline","status":"enabled","queryCondition":{"queryText":"let prev_offline_ids = Unifi_SiteManager_Devices_CL\n    | where TimeGenerated between (ago(45m) .. ago(15m))\n    | summarize arg_max(TimeGenerated, *) by Id\n    | where Status == \"offline\"\n    | distinct Id;\nUnifi_SiteManager_Devices_CL\n| where TimeGenerated > ago(15m)\n| summarize arg_max(TimeGenerated, *) by Id\n| where Status == \"offline\"\n| extend IsNew = Id !in (prev_offline_ids)\n| summarize\n    TimeGenerated = max(TimeGenerated), OfflineDeviceCount = count(),\n    NewlyOfflineCount = countif(IsNew),\n    OfflineDevices = make_list(coalesce(Name, Id)),\n    NewlyOfflineDevices = make_list_if(coalesce(Name, Id), IsNew),\n    ProductLines = make_set(ProductLine)\n| where OfflineDeviceCount >= 3\n| where NewlyOfflineCount > 0\n| extend\n    TimeGenerated = now(),\n    OfflineDeviceList = strcat_array(OfflineDevices, \", \"),\n    NewlyOfflineList = strcat_array(NewlyOfflineDevices, \", \"),\n    AffectedProductLines = strcat_array(ProductLines, \", \")\n| extend Activity = strcat(NewlyOfflineCount, ' device(s) newly offline (', OfflineDeviceCount, ' total offline): ', NewlyOfflineList)\n| project\n    TimeGenerated,\n    OfflineDeviceCount,\n    NewlyOfflineCount,\n    OfflineDeviceList,\n    NewlyOfflineList,\n    AffectedProductLines,\n    Activity"},"schedule":{"frequency":"PT15M","lookback":"PT30M"},"detectionAction":{"alertTemplate":{"title":"UniFi Site Manager: Multiple Devices Offline","description":"Identifies when multiple UniFi devices go offline simultaneously, typically signaling a power outage, upstream connectivity failure, or infrastructure issue requiring investigation.","severity":"high","tactics":[{"tactic":"Impact","techniques":[{"technique":"T1489"},{"technique":"T1499"}]}],"entityMappings":{"cloudApplications":[{"nameColumn":"AffectedProductLines"}]}}},"description":"Identifies when multiple UniFi devices go offline simultaneously, typically signaling a power outage, upstream connectivity failure, or infrastructure issue requiring investigation."}
'@,
@'
{"id":"unifi-site-manager-new-critical-notifications-appeared","displayName":"UniFi Site Manager: New critical notifications appeared","status":"enabled","queryCondition":{"queryText":"let prev = Unifi_SiteManager_Sites_CL\n    | where TimeGenerated between (ago(30m) .. ago(15m))\n    | summarize arg_max(TimeGenerated, *) by tostring(SiteId)\n    | project siteId_s = tostring(SiteId), prevCritical = CriticalNotifications;\nUnifi_SiteManager_Sites_CL\n| where TimeGenerated > ago(15m)\n| summarize arg_max(TimeGenerated, *) by tostring(SiteId)\n| extend siteId_s = tostring(SiteId), CriticalCount = CriticalNotifications\n| join kind=inner prev on siteId_s\n| where CriticalCount > prevCritical\n| extend NewCriticals = CriticalCount - prevCritical\n| extend Activity = strcat(NewCriticals, ' new critical notification(s) - count went ', prevCritical, ' -> ', CriticalCount)\n| project TimeGenerated, SiteId, SiteName, Activity, prevCritical, CriticalCount, NewCriticals"},"schedule":{"frequency":"PT15M","lookback":"PT45M"},"detectionAction":{"alertTemplate":{"title":"UniFi Site Manager: New critical notifications appeared","description":"Identifies when the UniFi critical-notification count increases since the previous poll, signaling at least one new critical-severity alarm has appeared.","severity":"medium","tactics":[{"tactic":"Impact","techniques":[{"technique":"T1499"}]}],"entityMappings":{"hosts":[{"nameColumn":"SiteId","dnsDomainColumn":"SiteName"}]}}},"description":"Identifies when the UniFi critical-notification count increases since the previous poll, signaling at least one new critical-severity alarm has appeared."}
'@,
@'
{"id":"unifi-site-manager-new-device-adopted","displayName":"UniFi Site Manager: New Device Adopted","status":"enabled","queryCondition":{"queryText":"// UniFi New Device Adopted Detection\nUnifi_SiteManager_Devices_CL\n| where TimeGenerated > ago(1h)\n| where isnotempty(AdoptionTime)\n| extend AdoptionDateTime = todatetime(AdoptionTime)\n| where AdoptionDateTime > ago(1h)\n| summarize arg_max(TimeGenerated, *) by Id\n| extend\n    DeviceName = coalesce(Name, \"Unnamed\"),\n    DeviceId = Id,\n    Model = Model,\n    IPAddress = Ip,\n    MACAddress = Mac,\n    ProductLine = ProductLine,\n    FirmwareVersion = Version,\n    Shortname = Shortname\n| extend HostName = DeviceName\n| project\n    TimeGenerated,\n    AdoptionTime = AdoptionDateTime,\n    DeviceName,\n    DeviceId,\n    Model,\n    IPAddress,\n    MACAddress,\n    ProductLine,\n    Status = Status,\n    FirmwareVersion,\n    Shortname,\n    HostName"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"UniFi Site Manager: New Device Adopted","description":"Identifies when a new device is adopted into the UniFi network. While often legitimate, unexpected adoptions may indicate unauthorized hardware additions.","severity":"informational","tactics":[{"tactic":"InitialAccess","techniques":[{"technique":"T1200"},{"technique":"T1133"}]},{"tactic":"Persistence"}],"entityMappings":{"hosts":[{"nameColumn":"HostName"}],"ips":[{"addressColumn":"IPAddress"}]}}},"description":"Identifies when a new device is adopted into the UniFi network. While often legitimate, unexpected adoptions may indicate unauthorized hardware additions."}
'@,
@'
{"id":"unifi-site-manager-new-wan-issue-index-recorded","displayName":"UniFi Site Manager: New WAN issue index recorded","status":"enabled","queryCondition":{"queryText":"// UniFi reports a monotonically-rising wanIssues.count rather than discrete events.\n// Detect a NEW occurrence by checking whether the per-site max(count) has grown\n// in the most recent 15-min window vs the prior 15-min window.\nUnifi_SiteManager_Sites_CL\n| where TimeGenerated > ago(45m)\n| extend siteId_s = tostring(SiteId)\n| where isnotempty(tostring(SiteStatistics.wans.WAN))\n| mv-expand issue = todynamic(tostring(SiteStatistics.wans.WAN.wanIssues))\n| extend issueCount = tolong(issue.count), idx = tolong(issue.index)\n| summarize\n    TimeGenerated = max(TimeGenerated), PrevMaxCount = maxif(issueCount, TimeGenerated < ago(15m)),\n    CurrentMaxCount = maxif(issueCount, TimeGenerated >= ago(15m)),\n    LatestIndex = maxif(idx, TimeGenerated >= ago(15m))\n    by siteId_s, SiteName\n| extend PrevMaxCount = coalesce(PrevMaxCount, tolong(0))\n| where CurrentMaxCount > PrevMaxCount\n| extend\n    TimeGenerated = now(),\n    Delta = CurrentMaxCount - PrevMaxCount,\n    Activity = strcat('New WAN issue: count rose from ', PrevMaxCount, ' to ', CurrentMaxCount)\n| project TimeGenerated, SiteId = siteId_s, SiteName, Activity, IssueIndex = LatestIndex, PrevMaxCount, CurrentMaxCount, Delta"},"schedule":{"frequency":"PT15M","lookback":"PT45M"},"detectionAction":{"alertTemplate":{"title":"UniFi Site Manager: New WAN issue index recorded","description":"Identifies a newly-recorded UniFi WAN issue index. May indicate ISP problems, hardware fault, or active denial-of-service pressure on the gateway.","severity":"medium","tactics":[{"tactic":"Impact","techniques":[{"technique":"T1498"}]}],"entityMappings":{"hosts":[{"nameColumn":"SiteId","dnsDomainColumn":"SiteName"}]}}},"description":"Identifies a newly-recorded UniFi WAN issue index. May indicate ISP problems, hardware fault, or active denial-of-service pressure on the gateway."}
'@,
@'
{"id":"unifi-site-manager-new-wan2-secondary-issue-recorded","displayName":"UniFi Site Manager: New WAN2 (secondary) issue recorded","status":"enabled","queryCondition":{"queryText":"// UniFi reports a monotonically-rising wanIssues.count rather than discrete events.\n// Detect a NEW occurrence by checking whether the per-site max(count) has grown\n// in the most recent 15-min window vs the prior 15-min window.\nUnifi_SiteManager_Sites_CL\n| where TimeGenerated > ago(45m)\n| extend siteId_s = tostring(SiteId)\n| where isnotempty(tostring(SiteStatistics.wans.WAN2))\n| mv-expand issue = todynamic(tostring(SiteStatistics.wans.WAN2.wanIssues))\n| extend issueCount = tolong(issue.count), idx = tolong(issue.index)\n| summarize\n    TimeGenerated = max(TimeGenerated), PrevMaxCount = maxif(issueCount, TimeGenerated < ago(15m)),\n    CurrentMaxCount = maxif(issueCount, TimeGenerated >= ago(15m)),\n    LatestIndex = maxif(idx, TimeGenerated >= ago(15m))\n    by siteId_s, SiteName\n| extend PrevMaxCount = coalesce(PrevMaxCount, tolong(0))\n| where CurrentMaxCount > PrevMaxCount\n| extend\n    TimeGenerated = now(),\n    Delta = CurrentMaxCount - PrevMaxCount,\n    Activity = strcat('New WAN2 issue: count rose from ', PrevMaxCount, ' to ', CurrentMaxCount)\n| project TimeGenerated, SiteId = siteId_s, SiteName, Activity, IssueIndex = LatestIndex, PrevMaxCount, CurrentMaxCount, Delta"},"schedule":{"frequency":"PT15M","lookback":"PT45M"},"detectionAction":{"alertTemplate":{"title":"UniFi Site Manager: New WAN2 (secondary) issue recorded","description":"Identifies a new issue index on the secondary WAN failover link. Fires only on newly-recorded issue indexes, not while existing issues persist.","severity":"medium","tactics":[{"tactic":"Impact","techniques":[{"technique":"T1498"}]}],"entityMappings":{"hosts":[{"nameColumn":"SiteId","dnsDomainColumn":"SiteName"}]}}},"description":"Identifies a new issue index on the secondary WAN failover link. Fires only on newly-recorded issue indexes, not while existing issues persist."}
'@,
@'
{"id":"unifi-site-manager-pending-firmware-updates-outstanding-for-7d","displayName":"UniFi Site Manager: Pending firmware updates outstanding for 7d+","status":"enabled","queryCondition":{"queryText":"Unifi_SiteManager_Sites_CL\n      | where TimeGenerated > ago(7d)\n| extend pendingUpdates = PendingUpdateDevices\n      | summarize MinPending = min(pendingUpdates), MaxPending = max(pendingUpdates), arg_max(TimeGenerated, pendingUpdates) by SiteId, SiteName\n      | where MinPending > 0\n      | extend Activity = strcat('Pending updates sustained - current ', pendingUpdates, ' device(s)')\n      | project TimeGenerated, SiteId, SiteName, Activity, PendingDevices = pendingUpdates"},"schedule":{"frequency":"P1D","lookback":"P30D"},"detectionAction":{"alertTemplate":{"title":"UniFi Site Manager: Pending firmware updates outstanding for 7d+","description":"Identifies sites with pending firmware updates outstanding continuously for the last 7 days, indicating patch debt that should be scheduled.","severity":"low","tactics":[{"tactic":"Reconnaissance","techniques":[{"technique":"T1595"}]}],"entityMappings":{"hosts":[{"nameColumn":"SiteId","dnsDomainColumn":"SiteName"}]}}},"description":"Identifies sites with pending firmware updates outstanding continuously for the last 7 days, indicating patch debt that should be scheduled."}
'@,
@'
{"id":"unifi-site-manager-site-health-critical","displayName":"UniFi Site Manager: Site Health Critical","status":"enabled","queryCondition":{"queryText":"// UniFi Site Health Critical Detection\nlet OfflineThreshold = 3;\nUnifi_SiteManager_Sites_CL\n| where TimeGenerated > ago(30m)\n| summarize arg_max(TimeGenerated, *) by SiteId\n| where OfflineDevices >= OfflineThreshold\n| extend\n    AvailabilityPct = round(100.0 * (TotalDevices - OfflineDevices) / TotalDevices, 1),\n    TotalClients = WifiClients + WiredClients\n| project\n    TimeGenerated,\n    SiteId = SiteId,\n    SiteName = SiteName,\n    TotalDevices = TotalDevices,\n    OfflineDevices = OfflineDevices,\n    OnlineDevices = TotalDevices - OfflineDevices,\n    AvailabilityPct,\n    TotalClients,\n    WiFiClients = WifiClients,\n    WiredClients = WiredClients,\n    Timezone = Timezone"},"schedule":{"frequency":"PT15M","lookback":"PT30M"},"detectionAction":{"alertTemplate":{"title":"UniFi Site Manager: Site Health Critical","description":"Identifies when a site has multiple offline devices, indicating significant site-level issues such as a power outage, network failure, or infrastructure problem.","severity":"high","tactics":[{"tactic":"Impact","techniques":[{"technique":"T1489"},{"technique":"T1499"}]}],"entityMappings":{"hosts":[{"nameColumn":"SiteId","dnsDomainColumn":"SiteName"}]}}},"description":"Identifies when a site has multiple offline devices, indicating significant site-level issues such as a power outage, network failure, or infrastructure problem."}
'@,
@'
{"id":"unifi-site-manager-system-log-shipping-disabled","displayName":"UniFi Site Manager: System log shipping disabled","status":"enabled","queryCondition":{"queryText":"let prev = Unifi_SiteManager_Hosts_CL\n          | where TimeGenerated between (ago(30m) .. ago(15m))\n          | summarize arg_max(TimeGenerated, *) by Id\n          | project id_s = Id, prevState = tostring(ReportedState.cloudSystemLogState);\n      Unifi_SiteManager_Hosts_CL\n      | where TimeGenerated > ago(15m)\n      | summarize arg_max(TimeGenerated, *) by Id\n      | extend id_s = Id,\n               SiteName = tostring(ReportedState.name),\n               currentState = tostring(ReportedState.cloudSystemLogState)\n      | join kind=inner prev on id_s\n      | where currentState == 'disabled' and prevState == 'enabled'\n      | extend Activity = strcat('Cloud system log shipping was disabled on host ', SiteName, ' (', prevState, ' -> ', currentState, ')')\n      | project TimeGenerated, Id, SiteName, Activity, prevState, currentState"},"schedule":{"frequency":"PT15M","lookback":"PT45M"},"detectionAction":{"alertTemplate":{"title":"UniFi Site Manager: System log shipping disabled","description":"Identifies when a UniFi host transitions cloudSystemLogState from enabled to disabled. This defense-evasion signal may indicate an attacker silencing audit trails.","severity":"high","tactics":[{"tactic":"DefenseEvasion","techniques":[{"technique":"T1562"}]}],"entityMappings":{"hosts":[{"nameColumn":"Id","dnsDomainColumn":"SiteName"}]}}},"description":"Identifies when a UniFi host transitions cloudSystemLogState from enabled to disabled. This defense-evasion signal may indicate an attacker silencing audit trails."}
'@,
@'
{"id":"unifi-site-manager-wan-uptime-below-99","displayName":"UniFi Site Manager: WAN uptime below 99%","status":"enabled","queryCondition":{"queryText":"Unifi_SiteManager_Sites_CL\n      | where TimeGenerated > ago(1h)\n| extend wanUptime = WanUptimePct\n      | where isnotnull(wanUptime) and wanUptime < 99.0\n      | summarize arg_max(TimeGenerated, *) by SiteId, SiteName\n      | extend Activity = strcat('WAN uptime ', round(wanUptime, 2), '% (below 99% SLA threshold)')\n      | project TimeGenerated, SiteId, SiteName, Activity, WanUptimePct = round(wanUptime, 2)"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"UniFi Site Manager: WAN uptime below 99%","description":"Identifies when site WAN uptime falls below 99 percent, an SLA-grade availability problem. Combine with the ISP Downtime rule for root-cause attribution.","severity":"medium","tactics":[{"tactic":"Impact","techniques":[{"technique":"T1499"}]}],"entityMappings":{"hosts":[{"nameColumn":"SiteId","dnsDomainColumn":"SiteName"}]}}},"description":"Identifies when site WAN uptime falls below 99 percent, an SLA-grade availability problem. Combine with the ISP Downtime rule for root-cause attribution."}
'@,
@'
{"id":"unifi-site-manager-wifi-quality-degraded-high-tx-retry","displayName":"UniFi Site Manager: WiFi quality degraded (high TX retry)","status":"enabled","queryCondition":{"queryText":"Unifi_SiteManager_Sites_CL\n      | where TimeGenerated > ago(1h)\n| extend txRetry = WifiTxRetryPct\n      | where txRetry > 5.0\n      | summarize arg_max(TimeGenerated, *) by SiteId, SiteName\n      | extend Activity = strcat('TX retry rate ', round(txRetry, 1), '% (>5% threshold)')\n      | project TimeGenerated, SiteId, SiteName, Activity, TxRetryPct = round(txRetry, 1)"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"UniFi Site Manager: WiFi quality degraded (high TX retry)","description":"Identifies when the site-wide WiFi TX retry rate exceeds 5 percent, which may indicate RF interference, channel congestion, or active wireless attack.","severity":"low","tactics":[{"tactic":"Impact","techniques":[{"technique":"T1498"}]}],"entityMappings":{"hosts":[{"nameColumn":"SiteId","dnsDomainColumn":"SiteName"}]}}},"description":"Identifies when the site-wide WiFi TX retry rate exceeds 5 percent, which may indicate RF interference, channel congestion, or active wireless attack."}
'@
)
if ($SwitchOn -eq '' -and $Mode -ne 'TestOnly') { $SwitchOn = (Read-Host "Switch the $($rules.Count) rules on as they're created? A new rule checks the last 30 days straight away, so a noisy one alerts at once. Type y for yes, or press Enter to create them switched off") -match '^\s*y' }
if ($SwitchOn -ne $true) { $rules = @($rules | ForEach-Object { $_.Replace('"status":"enabled"', '"status":"disabled"') }) }
# The tables the rules read, and how many rules read each: name = @(rules, 'defender' or 'sentinel')
$cdTables = @{ 'Unifi_SiteManager_Devices_CL' = @(6, 'sentinel'); 'Unifi_SiteManager_Hosts_CL' = @(3, 'sentinel'); 'Unifi_SiteManager_ISPMetrics_CL' = @(5, 'sentinel'); 'Unifi_SiteManager_Sites_CL' = @(11, 'sentinel') }
$origin = @{}
# assigned first: Windows PowerShell 5.1 passes a JSON array through the pipeline as one object
$src = @'
[{"ruleId":"unifi-site-manager-console-firmware-likely-security-relevant","guid":"","id":"","on":true},{"ruleId":"unifi-site-manager-controller-connection-state-change","guid":"","id":"","on":true},{"ruleId":"unifi-site-manager-data-connector-health","guid":"","id":"","on":true},{"ruleId":"unifi-site-manager-device-offline","guid":"","id":"","on":true},{"ruleId":"unifi-site-manager-external-wan-ip-changed","guid":"","id":"","on":true},{"ruleId":"unifi-site-manager-firmware-update-available","guid":"","id":"","on":true},{"ruleId":"unifi-site-manager-ips-signature-count-dropped-50","guid":"","id":"","on":true},{"ruleId":"unifi-site-manager-ips-ids-disabled-or-misconfigured","guid":"","id":"","on":true},{"ruleId":"unifi-site-manager-isp-downtime","guid":"","id":"","on":true},{"ruleId":"unifi-site-manager-isp-high-latency","guid":"","id":"","on":true},{"ruleId":"unifi-site-manager-isp-packet-loss","guid":"","id":"","on":true},{"ruleId":"unifi-site-manager-isp-sla-breach","guid":"","id":"","on":true},{"ruleId":"unifi-site-manager-multiple-devices-offline","guid":"","id":"","on":true},{"ruleId":"unifi-site-manager-new-critical-notifications-appeared","guid":"","id":"","on":true},{"ruleId":"unifi-site-manager-new-device-adopted","guid":"","id":"","on":true},{"ruleId":"unifi-site-manager-new-wan-issue-index-recorded","guid":"","id":"","on":true},{"ruleId":"unifi-site-manager-new-wan2-secondary-issue-recorded","guid":"","id":"","on":true},{"ruleId":"unifi-site-manager-pending-firmware-updates-outstanding-for-7d","guid":"","id":"","on":true},{"ruleId":"unifi-site-manager-site-health-critical","guid":"","id":"","on":true},{"ruleId":"unifi-site-manager-system-log-shipping-disabled","guid":"","id":"","on":true},{"ruleId":"unifi-site-manager-wan-uptime-below-99","guid":"","id":"","on":true},{"ruleId":"unifi-site-manager-wifi-quality-degraded-high-tx-retry","guid":"","id":"","on":true}]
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
