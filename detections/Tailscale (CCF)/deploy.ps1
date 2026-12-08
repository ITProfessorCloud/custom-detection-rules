# IT Professor rule converter: 24 custom detection rules for Microsoft Defender XDR.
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
{"id":"tailscale-premium-derp-relay-traffic-surge","displayName":"Tailscale Premium: DERP relay traffic surge","status":"enabled","queryCondition":{"queryText":"let minFlows = 20;\nlet relayedPctThreshold = 75.0;\nTailscale_Network_CL\n| where TimeGenerated > ago(15m)\n| summarize\n    TimeGenerated = max(TimeGenerated), TotalFlows = count(),\n    RelayedFlows = countif(IsRelayed)\n    by SrcNodeName, SrcUser, SrcOs, SrcTags=tostring(SrcTags)\n| where TotalFlows >= minFlows\n| extend RelayedPct = round(100.0 * RelayedFlows / TotalFlows, 1)\n| where RelayedPct > relayedPctThreshold\n| project TimeGenerated, SrcNodeName, SrcUser, SrcOs, SrcTags, TotalFlows, RelayedFlows, RelayedPct\n| order by RelayedPct desc"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"Tailscale Premium: DERP relay traffic surge","description":"Identifies when a source node has more than 75 percent of its recent flows falling back to a DERP relay (Tailscale IsRelayed flag, traffic via 127.3.3.40). Operational signal useful for spotting policy drift.","severity":"low","tactics":[{"tactic":"CommandAndControl","techniques":[{"technique":"T1572"}]}],"entityMappings":{"hosts":[{"nameColumn":"SrcNodeName"}],"accounts":[{"nameColumn":"SrcUser"}]}}},"description":"Identifies when a source node has more than 75 percent of its recent flows falling back to a DERP relay (Tailscale IsRelayed flag, traffic via 127.3.3.40). Operational signal useful for spotting policy drift."}
'@,
@'
{"id":"tailscale-premium-large-outbound-transfer-over-tailnet","displayName":"Tailscale Premium: Large outbound transfer over tailnet","status":"enabled","queryCondition":{"queryText":"let bytesThreshold = 100 * 1024 * 1024;\nTailscale_Network_CL\n| where TimeGenerated > ago(1h)\n| where HasVirtualTraffic\n| mv-expand t = VirtualTraffic\n| extend Src = tostring(t.src), Dst = tostring(t.dst), Proto = toint(t.proto), Bytes = tolong(t.txBytes) + tolong(t.rxBytes), Pkts = tolong(t.txPkts) + tolong(t.rxPkts)\n| summarize TimeGenerated = max(TimeGenerated), TotalBytes = sum(Bytes), TotalPackets = sum(Pkts) by NodeId, SrcNodeName, SrcUser, DstNodeName, DstUser, Src, Dst, Proto\n| where TotalBytes > bytesThreshold\n| extend TotalMB = round(TotalBytes / 1024.0 / 1024.0, 2)\n| order by TotalBytes desc"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Tailscale Premium: Large outbound transfer over tailnet","description":"Identifies when a single src-dst pair transfers more than 100 MB over the tailnet within a 1-hour window. Large bursts can indicate data staging, exfiltration, or a misconfigured backup. Requires Tailscale Premium or Enterprise.","severity":"medium","tactics":[{"tactic":"Exfiltration","techniques":[{"technique":"T1041"},{"technique":"T1020"}]},{"tactic":"Collection"}],"entityMappings":{"hosts":[{"nameColumn":"SrcNodeName"},{"nameColumn":"DstNodeName"}],"accounts":[{"nameColumn":"SrcUser"}],"ips":[{"addressColumn":"Src"}]}}},"description":"Identifies when a single src-dst pair transfers more than 100 MB over the tailnet within a 1-hour window. Large bursts can indicate data staging, exfiltration, or a misconfigured backup. Requires Tailscale Premium or Enterprise."}
'@,
@'
{"id":"tailscale-premium-mass-fan-out-from-single-node","displayName":"Tailscale Premium: Mass fan-out from single node","status":"enabled","queryCondition":{"queryText":"let dstThreshold = 25;\nTailscale_Network_CL\n| where TimeGenerated > ago(15m)\n| where HasVirtualTraffic\n| mv-expand t = VirtualTraffic\n| extend Src = tostring(t.src), Dst = tostring(t.dst)\n| summarize TimeGenerated = max(TimeGenerated), UniqueDestinations = dcount(Dst), TopDestinations = make_set(Dst, 25) by NodeId, SrcNodeName, SrcUser, SrcOs, SrcTags=tostring(SrcTags), Src\n| where UniqueDestinations >= dstThreshold\n| order by UniqueDestinations desc"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"Tailscale Premium: Mass fan-out from single node","description":"Identifies when a single node initiates flows to 25 or more unique destinations within a 15-minute window. Sudden fan-out is consistent with port scanning, lateral discovery, or worm-style propagation. Requires Tailscale Premium or Enterprise.","severity":"high","tactics":[{"tactic":"Discovery","techniques":[{"technique":"T1018"},{"technique":"T1046"}]},{"tactic":"LateralMovement","techniques":[{"technique":"T1021"}]}],"entityMappings":{"hosts":[{"nameColumn":"SrcNodeName"}],"accounts":[{"nameColumn":"SrcUser"}],"ips":[{"addressColumn":"Src"}]}}},"description":"Identifies when a single node initiates flows to 25 or more unique destinations within a 15-minute window. Sudden fan-out is consistent with port scanning, lateral discovery, or worm-style propagation. Requires Tailscale Premium or Enterprise."}
'@,
@'
{"id":"tailscale-premium-network-flow-beaconing-detected","displayName":"Tailscale Premium: Network flow beaconing detected","status":"enabled","queryCondition":{"queryText":"let lookback = 2d;\nlet minFlows = 10;\nlet beaconPercentThreshold = 80.0;\nTailscale_Network_CL\n| where TimeGenerated > ago(lookback)\n| where HasVirtualTraffic\n| mv-expand t = VirtualTraffic\n| extend Src = tostring(t.src), Dst = tostring(t.dst), Proto = toint(t.proto)\n| project TimeGenerated, Src, Dst, Proto, SrcNodeName, SrcUser, DstNodeName, DstUser\n| sort by Src asc, Dst asc, Proto asc, TimeGenerated asc\n| serialize\n| extend NextTime = next(TimeGenerated), NextSrc = next(Src), NextDst = next(Dst), NextProto = next(Proto)\n| where Src == NextSrc and Dst == NextDst and Proto == NextProto\n| extend DeltaSec = datetime_diff('second', NextTime, TimeGenerated)\n| where DeltaSec > 5\n| summarize TimeGenerated = max(TimeGenerated), DeltaCount = count() by Src, Dst, Proto, DeltaSec, SrcNodeName, SrcUser, DstNodeName, DstUser\n| summarize TimeGenerated = max(TimeGenerated), (MostFrequentDeltaCount, MostFrequentDeltaSec) = arg_max(DeltaCount, DeltaSec), TotalFlows = sum(DeltaCount) by Src, Dst, Proto, SrcNodeName, SrcUser, DstNodeName, DstUser\n| where TotalFlows >= minFlows\n| extend BeaconPercent = round(MostFrequentDeltaCount * 100.0 / TotalFlows, 1)\n| where BeaconPercent >= beaconPercentThreshold"},"schedule":{"frequency":"PT1H","lookback":"P2D"},"detectionAction":{"alertTemplate":{"title":"Tailscale Premium: Network flow beaconing detected","description":"Identifies when flows between a src-dst pair recur at a regular interval (80%+ of inter-flow gaps cluster on the same delta over 10+ flows). Signature of C2 beaconing or scheduled exfiltration. Requires Tailscale Premium or Enterprise.","severity":"medium","tactics":[{"tactic":"CommandAndControl","techniques":[{"technique":"T1071"},{"technique":"T1095"}]},{"tactic":"Exfiltration","techniques":[{"technique":"T1029"}]}],"entityMappings":{"hosts":[{"nameColumn":"SrcNodeName"},{"nameColumn":"DstNodeName"}],"accounts":[{"nameColumn":"SrcUser"}],"ips":[{"addressColumn":"Src"}]}}},"description":"Identifies when flows between a src-dst pair recur at a regular interval (80%+ of inter-flow gaps cluster on the same delta over 10+ flows). Signature of C2 beaconing or scheduled exfiltration. Requires Tailscale Premium or Enterprise."}
'@,
@'
{"id":"tailscale-premium-new-posture-integration-added","displayName":"Tailscale Premium: New posture integration added","status":"enabled","queryCondition":{"queryText":"Tailscale_Audit_CL\n| where Action == \"CREATE\"\n| where tostring(Target.type) == \"POSTURE_INTEGRATION\"\n  or tostring(Target.type) startswith \"POSTURE\"\n| extend ActorLogin = tostring(Actor.loginName)\n| extend Provider = tostring(Target.name)\n| project TimeGenerated, ActorLogin, Provider, Target, New, Origin"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"Tailscale Premium: New posture integration added","description":"Identifies when a new device-posture integration is added to the tailnet (Jamf, Kandji, Intune, Kolide, Defender for Endpoint, CrowdStrike, SentinelOne). Verify the addition was sanctioned.","severity":"medium","tactics":[{"tactic":"Persistence","techniques":[{"technique":"T1098"}]}],"entityMappings":{"accounts":[{"nameColumn":"ActorLogin"}]}}},"description":"Identifies when a new device-posture integration is added to the tailnet (Jamf, Kandji, Intune, Kolide, Defender for Endpoint, CrowdStrike, SentinelOne). Verify the addition was sanctioned."}
'@,
@'
{"id":"tailscale-premium-posture-integration-disabled-or-removed","displayName":"Tailscale Premium: Posture integration disabled or removed","status":"enabled","queryCondition":{"queryText":"Tailscale_Audit_CL\n| where Action in (\"DELETE\", \"UPDATE\")\n| where tostring(Target.type) == \"POSTURE_INTEGRATION\"\n  or tostring(Target.type) startswith \"POSTURE\"\n| extend ActorLogin = tostring(Actor.loginName)\n| extend Provider = tostring(Target.name)\n| project TimeGenerated, ActorLogin, Action, Provider, Target, Old, New, Origin"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"Tailscale Premium: Posture integration disabled or removed","description":"Identifies when a device-posture integration is disabled or removed from the tailnet. Posture integrations enforce device compliance - removal weakens fleet posture and is a possible defense-evasion step.","severity":"high","tactics":[{"tactic":"DefenseEvasion","techniques":[{"technique":"T1562"},{"technique":"T1556"}]},{"tactic":"Persistence"}],"entityMappings":{"accounts":[{"nameColumn":"ActorLogin"}]}}},"description":"Identifies when a device-posture integration is disabled or removed from the tailnet. Posture integrations enforce device compliance - removal weakens fleet posture and is a possible defense-evasion step."}
'@,
@'
{"id":"tailscale-premium-subnet-router-throughput-anomaly","displayName":"Tailscale Premium: Subnet router throughput anomaly","status":"enabled","queryCondition":{"queryText":"let baselineDays = 7d;\nlet recent = 1h;\nlet multiplier = 3.0;\nlet recentTraffic =\n    Tailscale_Network_CL\n    | where TimeGenerated > ago(recent)\n    | where HasSubnetTraffic\n    | mv-expand t = SubnetTraffic\n    | extend Bytes = tolong(t.txBytes) + tolong(t.rxBytes)\n    | summarize TimeGenerated = max(TimeGenerated), RecentBytes = sum(Bytes) by NodeId, SrcNodeName, SrcUser, SrcOs, SrcTags=tostring(SrcTags);\nlet baseline =\n    Tailscale_Network_CL\n    | where TimeGenerated between (ago(baselineDays + recent) .. ago(recent))\n    | where HasSubnetTraffic\n    | mv-expand t = SubnetTraffic\n    | extend Bytes = tolong(t.txBytes) + tolong(t.rxBytes)\n    | summarize TotalBaselineBytes = sum(Bytes) by NodeId\n    | extend BaselineHourlyBytes = TotalBaselineBytes / 168.0;\nrecentTraffic\n| join kind=inner baseline on NodeId\n| where RecentBytes > BaselineHourlyBytes * multiplier\n| extend Multiplier = round(RecentBytes / BaselineHourlyBytes, 1), RecentMB = round(RecentBytes / 1024.0 / 1024.0, 2), BaselineHourlyMB = round(BaselineHourlyBytes / 1024.0 / 1024.0, 2)\n| project TimeGenerated, NodeId, SrcNodeName, SrcUser, SrcOs, SrcTags, RecentMB, BaselineHourlyMB, Multiplier\n| order by Multiplier desc"},"schedule":{"frequency":"PT1H","lookback":"P8D"},"detectionAction":{"alertTemplate":{"title":"Tailscale Premium: Subnet router throughput anomaly","description":"Identifies when a subnet router (gateway node bridging the tailnet to an on-prem or cloud subnet) handles 3x or more its 7-day baseline traffic in the last hour. Spikes can indicate exfiltration or scanning. Requires Tailscale Premium or Enterprise.","severity":"low","tactics":[{"tactic":"Exfiltration","techniques":[{"technique":"T1041"}]},{"tactic":"CommandAndControl","techniques":[{"technique":"T1572"}]}],"entityMappings":{"hosts":[{"nameColumn":"SrcNodeName"}],"accounts":[{"nameColumn":"SrcUser"}]}}},"description":"Identifies when a subnet router (gateway node bridging the tailnet to an on-prem or cloud subnet) handles 3x or more its 7-day baseline traffic in the last hour. Spikes can indicate exfiltration or scanning. Requires Tailscale Premium or Enterprise."}
'@,
@'
{"id":"tailscale-premium-unexpected-exit-node-egress","displayName":"Tailscale Premium: Unexpected exit-node egress","status":"enabled","queryCondition":{"queryText":"let baseline = 7d;\nlet recent = 1h;\nlet recentEgress =\n    Tailscale_Network_CL\n    | where TimeGenerated > ago(recent)\n    | where HasExitTraffic\n    | mv-expand t = ExitTraffic\n    | extend Src = tostring(t.src), ExitDst = tostring(t.dst), Bytes = tolong(t.txBytes) + tolong(t.rxBytes)\n    | summarize TimeGenerated = max(TimeGenerated), FirstSeen = min(TimeGenerated), TotalBytes = sum(Bytes) by NodeId, SrcNodeName, SrcUser, SrcOs, Src, ExitDst;\nlet baselineEgress =\n    Tailscale_Network_CL\n    | where TimeGenerated between (ago(baseline + recent) .. ago(recent))\n    | where HasExitTraffic\n    | mv-expand t = ExitTraffic\n    | extend Src = tostring(t.src), ExitDst = tostring(t.dst)\n    | distinct NodeId, Src, ExitDst;\nrecentEgress\n| join kind=leftanti baselineEgress on NodeId, Src, ExitDst\n| extend TotalMB = round(TotalBytes / 1024.0 / 1024.0, 2)"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Tailscale Premium: Unexpected exit-node egress","description":"Identifies when a node sends traffic via an exit node not used in the prior 7-day baseline. First-seen exit destinations from a node may indicate routing-policy drift, data exfiltration, or compromise.","severity":"medium","tactics":[{"tactic":"CommandAndControl","techniques":[{"technique":"T1090"}]},{"tactic":"Exfiltration","techniques":[{"technique":"T1041"}]}],"entityMappings":{"hosts":[{"nameColumn":"SrcNodeName"}],"accounts":[{"nameColumn":"SrcUser"}],"ips":[{"addressColumn":"Src"}]}}},"description":"Identifies when a node sends traffic via an exit node not used in the prior 7-day baseline. First-seen exit destinations from a node may indicate routing-policy drift, data exfiltration, or compromise."}
'@,
@'
{"id":"tailscale-auth-key-created","displayName":"Tailscale: Auth key created","status":"enabled","queryCondition":{"queryText":"Tailscale_Audit_CL\n      | where Action == \"CREATE\"\n      | where tostring(Target.type) == \"AUTH_KEY\"\n      | extend ActorLogin = tostring(Actor.loginName)\n      | extend KeyDescription = tostring(New.description)\n      | extend Reusable = tostring(New.reusable)\n      | extend Ephemeral = tostring(New.ephemeral)\n      | project TimeGenerated, ActorLogin, KeyDescription, Reusable, Ephemeral, Origin, New"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"Tailscale: Auth key created","description":"Identifies when a new Tailscale auth key is generated. Auth keys allow unattended device enrollment into the tailnet - confirm it was expected and revoke if not.","severity":"low","tactics":[{"tactic":"Persistence","techniques":[{"technique":"T1098"}]}],"entityMappings":{"accounts":[{"nameColumn":"ActorLogin"}]}}},"description":"Identifies when a new Tailscale auth key is generated. Auth keys allow unattended device enrollment into the tailnet - confirm it was expected and revoke if not."}
'@,
@'
{"id":"tailscale-device-key-expiring-within-7-days","displayName":"Tailscale: Device key expiring within 7 days","status":"enabled","queryCondition":{"queryText":"Tailscale_Devices_CL\n| where TimeGenerated > ago(6h)\n| summarize arg_max(TimeGenerated, *) by DeviceId\n| where KeyExpiryDisabled == false\n| where isnotnull(Expires)\n| where Expires between (now() .. now() + 7d)\n| extend DaysToExpiry = datetime_diff('day', Expires, now())\n| project TimeGenerated, DeviceName, Hostname, User, Os, DaysToExpiry, Expires, LastSeen"},"schedule":{"frequency":"PT3H","lookback":"PT12H"},"detectionAction":{"alertTemplate":{"title":"Tailscale: Device key expiring within 7 days","description":"Identifies tailnet devices whose machine key expires within the next 7 days and where key expiry is not disabled. Surface proactively so renewal can be scheduled rather than forced during an outage.","severity":"medium","tactics":[{"tactic":"InitialAccess","techniques":[{"technique":"T1078"}]}],"entityMappings":{"hosts":[{"nameColumn":"Hostname"}],"accounts":[{"upnColumn":"User"}]}}},"description":"Identifies tailnet devices whose machine key expires within the next 7 days and where key expiry is not disabled. Surface proactively so renewal can be scheduled rather than forced during an outage."}
'@,
@'
{"id":"tailscale-device-started-advertising-subnet-routes","displayName":"Tailscale: Device started advertising subnet routes","status":"enabled","queryCondition":{"queryText":"let recent =\n    Tailscale_Devices_CL\n    | where TimeGenerated > ago(1h)\n    | summarize arg_max(TimeGenerated, *) by DeviceId\n    | where array_length(AdvertisedRoutes) > 0;\nlet baseline =\n    Tailscale_Devices_CL\n    | where TimeGenerated between (ago(1d + 1h) .. ago(1h))\n    | summarize arg_max(TimeGenerated, *) by DeviceId\n    | where array_length(AdvertisedRoutes) > 0\n    | distinct DeviceId;\nrecent\n| join kind=leftanti baseline on DeviceId\n| project TimeGenerated, DeviceId, DeviceName, Hostname, User, AdvertisedRoutes, EnabledRoutes, LastSeen"},"schedule":{"frequency":"PT1H","lookback":"P1D"},"detectionAction":{"alertTemplate":{"title":"Tailscale: Device started advertising subnet routes","description":"Identifies when a tailnet device begins advertising subnet routes (subnet-router capability) not present in the previous snapshot. Unexpected advertisement may indicate a compromised node expanding reachable surface area or an unsanctioned admin change.","severity":"medium","tactics":[{"tactic":"LateralMovement","techniques":[{"technique":"T1021"}]},{"tactic":"Persistence","techniques":[{"technique":"T1556"}]}],"entityMappings":{"hosts":[{"nameColumn":"Hostname"}],"accounts":[{"upnColumn":"User"}]}}},"description":"Identifies when a tailnet device begins advertising subnet routes (subnet-router capability) not present in the previous snapshot. Unexpected advertisement may indicate a compromised node expanding reachable surface area or an unsanctioned admin change."}
'@,
@'
{"id":"tailscale-device-tailscale-ssh-newly-enabled","displayName":"Tailscale: Device Tailscale SSH newly enabled","status":"enabled","queryCondition":{"queryText":"let recent =\n    Tailscale_Devices_CL\n    | where TimeGenerated > ago(1h)\n    | summarize arg_max(TimeGenerated, *) by DeviceId\n    | where SshEnabled == true\n    | project TimeGenerated, DeviceId, DeviceName, Hostname, User, Os, ClientVersion, LastSeen;\nlet prior =\n    Tailscale_Devices_CL\n    | where TimeGenerated between (ago(2d) .. ago(1h))\n    | summarize arg_max(TimeGenerated, *) by DeviceId\n    | where SshEnabled == true\n    | distinct DeviceId;\nrecent\n| join kind=leftanti prior on DeviceId\n| project TimeGenerated = now(), DeviceName, Hostname, User, Os, ClientVersion, LastSeen"},"schedule":{"frequency":"PT1H","lookback":"P2D"},"detectionAction":{"alertTemplate":{"title":"Tailscale: Device Tailscale SSH newly enabled","description":"Identifies when Tailscale SSH is enabled on a device that previously did not have it. SSH provides authenticated shell access over the tailnet using Tailscale identity, broadening attack surface if unexpected. Verify and confirm the SSH ACL covers it.","severity":"medium","tactics":[{"tactic":"Persistence","techniques":[{"technique":"T1098"}]},{"tactic":"LateralMovement","techniques":[{"technique":"T1021"}]}],"entityMappings":{"hosts":[{"nameColumn":"Hostname"}],"accounts":[{"upnColumn":"User"}]}}},"description":"Identifies when Tailscale SSH is enabled on a device that previously did not have it. SSH provides authenticated shell access over the tailnet using Tailscale identity, broadening attack surface if unexpected. Verify and confirm the SSH ACL covers it."}
'@,
@'
{"id":"tailscale-dns-nameservers-modified","displayName":"Tailscale: DNS nameservers modified","status":"enabled","queryCondition":{"queryText":"Tailscale_Audit_CL\n| where Action == \"UPDATE\"\n| where tostring(Target.type) == \"TAILNET\"\n| where tostring(Target.property) == \"DNS_NAMESERVERS\"\n| extend ActorLogin = tostring(Actor.loginName)\n| extend OldServers = Old.dns\n| extend NewServers = New.dns\n| extend Added = set_difference(NewServers, OldServers)\n| extend Removed = set_difference(OldServers, NewServers)\n| project TimeGenerated, ActorLogin, OldServers, NewServers, Added, Removed, Origin"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"Tailscale: DNS nameservers modified","description":"Identifies when the tailnet's global DNS nameserver list is modified. Adding an attacker-controlled resolver as a tailnet-wide nameserver enables broad DNS hijacking for every device using MagicDNS resolution.","severity":"high","tactics":[{"tactic":"DefenseEvasion","techniques":[{"technique":"T1556"}]},{"tactic":"CommandAndControl","techniques":[{"technique":"T1568"}]}],"entityMappings":{"accounts":[{"nameColumn":"ActorLogin"}]}}},"description":"Identifies when the tailnet's global DNS nameserver list is modified. Adding an attacker-controlled resolver as a tailnet-wide nameserver enables broad DNS hijacking for every device using MagicDNS resolution."}
'@,
@'
{"id":"tailscale-exit-node-advertised-or-approved","displayName":"Tailscale: Exit node advertised or approved","status":"enabled","queryCondition":{"queryText":"Tailscale_Audit_CL\n      | where Action contains \"EXIT\" or tostring(New.advertisedExitNode) == \"true\" or tostring(New.allowedExitNode) == \"true\"\n      | extend ActorLogin = tostring(Actor.loginName)\n      | extend NodeName = tostring(Target.name)\n      | extend NodeId = tostring(Target.id)\n      | project TimeGenerated, ActorLogin, Action, NodeName, NodeId, Origin, New, Old"},"schedule":{"frequency":"PT30M","lookback":"PT30M"},"detectionAction":{"alertTemplate":{"title":"Tailscale: Exit node advertised or approved","description":"Identifies when a device starts advertising itself as an exit node, or when an admin approves one. Validate the device and operator - rogue exit nodes can intercept tailnet egress.","severity":"low","tactics":[{"tactic":"CommandAndControl","techniques":[{"technique":"T1090"}]},{"tactic":"Exfiltration"}],"entityMappings":{"accounts":[{"nameColumn":"ActorLogin"}],"hosts":[{"nameColumn":"NodeName"}]}}},"description":"Identifies when a device starts advertising itself as an exit node, or when an admin approves one. Validate the device and operator - rogue exit nodes can intercept tailnet egress."}
'@,
@'
{"id":"tailscale-external-shared-in-device-added","displayName":"Tailscale: External (shared-in) device added","status":"enabled","queryCondition":{"queryText":"let recent =\n    Tailscale_Devices_CL\n    | where TimeGenerated > ago(1h)\n    | summarize arg_max(TimeGenerated, *) by DeviceId\n    | where IsExternal == true\n    | project TimeGenerated, DeviceId, DeviceName, Hostname, User, Os, ClientVersion, Created, LastSeen, Tags;\nlet prior =\n    Tailscale_Devices_CL\n    | where TimeGenerated between (ago(2d) .. ago(1h))\n    | summarize arg_max(TimeGenerated, *) by DeviceId\n    | where IsExternal == true\n    | distinct DeviceId;\nrecent\n| join kind=leftanti prior on DeviceId\n| project TimeGenerated = now(), DeviceName, Hostname, User, Os, ClientVersion, Created, LastSeen, Tags"},"schedule":{"frequency":"PT1H","lookback":"P2D"},"detectionAction":{"alertTemplate":{"title":"Tailscale: External (shared-in) device added","description":"Identifies new external (shared-in) devices joining the tailnet that were not present in the prior 24-hour baseline. Each shared-in device expands the trust boundary - confirm the share matches a documented agreement and ACL scope.","severity":"medium","tactics":[{"tactic":"InitialAccess","techniques":[{"technique":"T1078"}]}],"entityMappings":{"hosts":[{"nameColumn":"Hostname"}],"accounts":[{"upnColumn":"User"}]}}},"description":"Identifies new external (shared-in) devices joining the tailnet that were not present in the prior 24-hour baseline. Each shared-in device expands the trust boundary - confirm the share matches a documented agreement and ACL scope."}
'@,
@'
{"id":"tailscale-magicdns-disabled","displayName":"Tailscale: MagicDNS disabled","status":"enabled","queryCondition":{"queryText":"Tailscale_Audit_CL\n| where Action == \"UPDATE\"\n| where tostring(Target.type) == \"TAILNET\"\n| where tostring(Target.property) == \"MAGICDNS_PREFERENCES\"\n| extend ActorLogin = tostring(Actor.loginName)\n| extend OldMagicDns = tobool(Old.magicDNS)\n| extend NewMagicDns = tobool(New.magicDNS)\n| where OldMagicDns == true and NewMagicDns == false\n| project TimeGenerated, ActorLogin, OldMagicDns, NewMagicDns, Origin"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"Tailscale: MagicDNS disabled","description":"Identifies when MagicDNS is turned off on the tailnet. Disabling MagicDNS changes DNS behaviour for every device and is occasionally a precursor to wider DNS hijacking - verify the change was intentional.","severity":"medium","tactics":[{"tactic":"DefenseEvasion","techniques":[{"technique":"T1556"}]}],"entityMappings":{"accounts":[{"nameColumn":"ActorLogin"}]}}},"description":"Identifies when MagicDNS is turned off on the tailnet. Disabling MagicDNS changes DNS behaviour for every device and is occasionally a precursor to wider DNS hijacking - verify the change was intentional."}
'@,
@'
{"id":"tailscale-mass-credential-revocation-in-short-window","displayName":"Tailscale: Mass credential revocation in short window","status":"enabled","queryCondition":{"queryText":"Tailscale_Audit_CL | where TimeGenerated > ago(1h)\n      | where Action in (\"REVOKE\", \"DELETE\")\n      | where tostring(Target.type) in (\"API_KEY\", \"OAUTH_CLIENT\", \"AUTH_KEY\")\n      | extend ActorLogin = tostring(Actor.loginName)\n      | summarize\n          RevokedCount = count(),\n          TargetTypes = make_set(tostring(Target.type)),\n          TargetIds = make_set(tostring(Target.id)),\n          FirstEvent = min(TimeGenerated),\n          LastEvent = max(TimeGenerated)\n        by ActorLogin, bin(TimeGenerated, 1h)\n      | where RevokedCount >= 5\n      | project TimeGenerated = LastEvent, ActorLogin, RevokedCount, TargetTypes, TargetIds, FirstEvent, LastEvent"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Tailscale: Mass credential revocation in short window","description":"Identifies when five or more API keys, OAuth clients, or auth keys are revoked or deleted within one hour. May be routine rotation, or a typical cleanup pattern after credential compromise.","severity":"high","tactics":[{"tactic":"DefenseEvasion","techniques":[{"technique":"T1070"}]},{"tactic":"Impact"}],"entityMappings":{"accounts":[{"nameColumn":"ActorLogin"}]}}},"description":"Identifies when five or more API keys, OAuth clients, or auth keys are revoked or deleted within one hour. May be routine rotation, or a typical cleanup pattern after credential compromise."}
'@,
@'
{"id":"tailscale-new-api-access-token-or-oauth-client-created","displayName":"Tailscale: New API access token or OAuth client created","status":"enabled","queryCondition":{"queryText":"Tailscale_Audit_CL\n      | where Action == \"CREATE\"\n      | where tostring(Target.type) in (\"API_KEY\", \"OAUTH_CLIENT\")\n      | extend ActorLogin = tostring(Actor.loginName)\n      | extend TargetName = tostring(Target.name)\n      | extend TargetId = tostring(Target.id)\n      | project TimeGenerated, ActorLogin, Action, TargetName, TargetId, Origin, New"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"Tailscale: New API access token or OAuth client created","description":"Identifies when a new API access token or OAuth client is created in the tailnet. These grant programmatic access - verify the actor and intent.","severity":"medium","tactics":[{"tactic":"Persistence","techniques":[{"technique":"T1098"},{"technique":"T1136"}]},{"tactic":"CredentialAccess"}],"entityMappings":{"accounts":[{"nameColumn":"ActorLogin"}]}}},"description":"Identifies when a new API access token or OAuth client is created in the tailnet. These grant programmatic access - verify the actor and intent."}
'@,
@'
{"id":"tailscale-oauth-client-or-api-key-created-with-write-scopes","displayName":"Tailscale: OAuth client or API key created with write scopes","status":"enabled","queryCondition":{"queryText":"Tailscale_Audit_CL\n| where EventType == \"CONFIG\"\n| where Action == \"CREATE\"\n| where tostring(Target.type) in (\"API_KEY\", \"OAUTH_CLIENT\")\n| extend Scopes = extract(@\"scopes\\s*-\\s*(.+)$\", 1, ActionDetails)\n| where Scopes contains \":write\"\n| extend WriteScopes = extract_all(@\"([a-zA-Z_]+:write)\", Scopes)\n| extend ActorLogin = tostring(Actor.loginName)\n| extend ActorType = tostring(Actor.type)\n| extend TargetName = tostring(Target.name)\n| extend TargetId = tostring(Target.id)\n| extend TargetType = tostring(Target.type)\n| project TimeGenerated, ActorLogin, ActorType, Action, TargetType, TargetName, TargetId, WriteScopes, Scopes, Origin, ActionDetails"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"Tailscale: OAuth client or API key created with write scopes","description":"Identifies creation of a Tailscale OAuth client or API access key whose granted scopes include WRITE permissions (anything matching :write). Tokens with write scopes are high-value adversary targets.","severity":"high","tactics":[{"tactic":"Persistence","techniques":[{"technique":"T1098"},{"technique":"T1136"}]},{"tactic":"PrivilegeEscalation"}],"entityMappings":{"accounts":[{"nameColumn":"ActorLogin"}]}}},"description":"Identifies creation of a Tailscale OAuth client or API access key whose granted scopes include WRITE permissions (anything matching :write). Tokens with write scopes are high-value adversary targets."}
'@,
@'
{"id":"tailscale-policy-file-acl-modified","displayName":"Tailscale: Policy file (ACL) modified","status":"enabled","queryCondition":{"queryText":"Tailscale_Audit_CL\n| where Action == \"UPDATE\"\n| where tostring(Target.type) == \"TAILNET\"\n| where tostring(Target.property) == \"ACL\"\n| extend ActorLogin = tostring(Actor.loginName)\n| project TimeGenerated, ActorLogin, Action, Target, Origin, Old, New"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"Tailscale: Policy file (ACL) modified","description":"Identifies when the tailnet ACL/policy file is modified. Review the diff - incorrect ACLs can silently expand blast radius across the tailnet.","severity":"medium","tactics":[{"tactic":"DefenseEvasion","techniques":[{"technique":"T1556"}]},{"tactic":"Persistence"}],"entityMappings":{"accounts":[{"nameColumn":"ActorLogin"}]}}},"description":"Identifies when the tailnet ACL/policy file is modified. Review the diff - incorrect ACLs can silently expand blast radius across the tailnet."}
'@,
@'
{"id":"tailscale-split-dns-configuration-modified","displayName":"Tailscale: Split-DNS configuration modified","status":"enabled","queryCondition":{"queryText":"Tailscale_Audit_CL\n| where Action == \"UPDATE\"\n| where tostring(Target.type) == \"TAILNET\"\n| where tostring(Target.property) == \"DNS_SPLIT_DNS\"\n| extend ActorLogin = tostring(Actor.loginName)\n| extend OldDomains = bag_keys(Old)\n| extend NewDomains = bag_keys(New)\n| extend AddedDomains = set_difference(NewDomains, OldDomains)\n| extend RemovedDomains = set_difference(OldDomains, NewDomains)\n| project TimeGenerated, ActorLogin, AddedDomains, RemovedDomains, Old, New, Origin"},"schedule":{"frequency":"PT15M","lookback":"PT15M"},"detectionAction":{"alertTemplate":{"title":"Tailscale: Split-DNS configuration modified","description":"Identifies when the tailnet split-DNS configuration is modified. Split-DNS overrides per-domain resolution within the tailnet - an attacker adding a new domain mapping or changing the resolver IP can hijack DNS for that domain.","severity":"high","tactics":[{"tactic":"DefenseEvasion","techniques":[{"technique":"T1556"}]},{"tactic":"CommandAndControl","techniques":[{"technique":"T1568"}]}],"entityMappings":{"accounts":[{"nameColumn":"ActorLogin"}]}}},"description":"Identifies when the tailnet split-DNS configuration is modified. Split-DNS overrides per-domain resolution within the tailnet - an attacker adding a new domain mapping or changing the resolver IP can hijack DNS for that domain."}
'@,
@'
{"id":"tailscale-tailnet-lock-validation-failed","displayName":"Tailscale: Tailnet lock validation failed","status":"enabled","queryCondition":{"queryText":"Tailscale_Devices_CL\n| where TimeGenerated > ago(1h)\n| summarize arg_max(TimeGenerated, *) by DeviceId\n| where isnotempty(TailnetLockError)\n| project TimeGenerated, DeviceName, Hostname, User, Os, ClientVersion, TailnetLockError, TailnetLockKey, LastSeen, Authorized"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Tailscale: Tailnet lock validation failed","description":"Identifies tailnet devices with a non-empty TailnetLockError, indicating the device failed tailnet-lock cryptographic validation. Suspicious - likely an unsigned node attempting to join.","severity":"high","tactics":[{"tactic":"DefenseEvasion","techniques":[{"technique":"T1556"},{"technique":"T1078"}]},{"tactic":"InitialAccess"}],"entityMappings":{"hosts":[{"nameColumn":"Hostname"}],"accounts":[{"upnColumn":"User"}]}}},"description":"Identifies tailnet devices with a non-empty TailnetLockError, indicating the device failed tailnet-lock cryptographic validation. Suspicious - likely an unsigned node attempting to join."}
'@,
@'
{"id":"tailscale-unauthorized-device-connected-to-control-plane","displayName":"Tailscale: Unauthorized device connected to control plane","status":"enabled","queryCondition":{"queryText":"Tailscale_Devices_CL\n| where TimeGenerated > ago(1h)\n| summarize arg_max(TimeGenerated, *) by DeviceId\n| where Authorized == false and ConnectedToControl == true\n| project TimeGenerated, DeviceName, Hostname, User, Os, ClientVersion, Created, LastSeen, MachineKey, NodeKey"},"schedule":{"frequency":"PT1H","lookback":"PT4H"},"detectionAction":{"alertTemplate":{"title":"Tailscale: Unauthorized device connected to control plane","description":"Identifies devices actively connected to the Tailscale control plane (ConnectedToControl=true) but not yet authorized by an admin (Authorized=false). Often benign onboarding but can indicate rogue joins.","severity":"high","tactics":[{"tactic":"InitialAccess","techniques":[{"technique":"T1078"}]},{"tactic":"Persistence","techniques":[{"technique":"T1098"}]}],"entityMappings":{"hosts":[{"nameColumn":"Hostname"}],"accounts":[{"upnColumn":"User"}]}}},"description":"Identifies devices actively connected to the Tailscale control plane (ConnectedToControl=true) but not yet authorized by an admin (Authorized=false). Often benign onboarding but can indicate rogue joins."}
'@,
@'
{"id":"tailscale-user-role-elevated-to-admin-or-owner","displayName":"Tailscale: User role elevated to admin or owner","status":"enabled","queryCondition":{"queryText":"let elevated = dynamic([\"admin\", \"network-admin\", \"owner\"]);\nlet recent =\n    Tailscale_Users_CL\n    | where TimeGenerated > ago(1h)\n    | summarize arg_max(TimeGenerated, *) by UserId\n    | where Role in (elevated)\n    | project TimeGenerated, UserId, LoginName, RoleNow = Role;\nlet prior =\n    Tailscale_Users_CL\n    | where TimeGenerated between (ago(2d) .. ago(1h))\n    | summarize arg_max(TimeGenerated, *) by UserId\n    | project UserId, RolePrior = Role;\nrecent\n| join kind=inner prior on UserId\n| where RoleNow != RolePrior\n| where RolePrior !in (elevated)\n| project TimeGenerated = now(), UserId, LoginName, RolePrior, RoleNow"},"schedule":{"frequency":"PT1H","lookback":"P2D"},"detectionAction":{"alertTemplate":{"title":"Tailscale: User role elevated to admin or owner","description":"Identifies when a user's tailnet role changes from a lower-privilege role to admin, network-admin, or owner between consecutive snapshots. Privilege escalation is a high-value attacker objective and warrants prompt review.","severity":"high","tactics":[{"tactic":"PrivilegeEscalation","techniques":[{"technique":"T1078"},{"technique":"T1098"}]},{"tactic":"Persistence"}],"entityMappings":{"accounts":[{"nameColumn":"LoginName"}]}}},"description":"Identifies when a user's tailnet role changes from a lower-privilege role to admin, network-admin, or owner between consecutive snapshots. Privilege escalation is a high-value attacker objective and warrants prompt review."}
'@
)
if ($SwitchOn -eq '' -and $Mode -ne 'TestOnly') { $SwitchOn = (Read-Host "Switch the $($rules.Count) rules on as they're created? A new rule checks the last 30 days straight away, so a noisy one alerts at once. Type y for yes, or press Enter to create them switched off") -match '^\s*y' }
if ($SwitchOn -ne $true) { $rules = @($rules | ForEach-Object { $_.Replace('"status":"enabled"', '"status":"disabled"') }) }
# The tables the rules read, and how many rules read each: name = @(rules, 'defender' or 'sentinel')
$cdTables = @{ 'Tailscale_Audit_CL' = @(11, 'sentinel'); 'Tailscale_Devices_CL' = @(6, 'sentinel'); 'Tailscale_Network_CL' = @(6, 'sentinel'); 'Tailscale_Users_CL' = @(1, 'sentinel') }
$origin = @{}
# assigned first: Windows PowerShell 5.1 passes a JSON array through the pipeline as one object
$src = @'
[{"ruleId":"tailscale-premium-derp-relay-traffic-surge","guid":"","id":"","on":true},{"ruleId":"tailscale-premium-large-outbound-transfer-over-tailnet","guid":"","id":"","on":true},{"ruleId":"tailscale-premium-mass-fan-out-from-single-node","guid":"","id":"","on":true},{"ruleId":"tailscale-premium-network-flow-beaconing-detected","guid":"","id":"","on":true},{"ruleId":"tailscale-premium-new-posture-integration-added","guid":"","id":"","on":true},{"ruleId":"tailscale-premium-posture-integration-disabled-or-removed","guid":"","id":"","on":true},{"ruleId":"tailscale-premium-subnet-router-throughput-anomaly","guid":"","id":"","on":true},{"ruleId":"tailscale-premium-unexpected-exit-node-egress","guid":"","id":"","on":true},{"ruleId":"tailscale-auth-key-created","guid":"","id":"","on":true},{"ruleId":"tailscale-device-key-expiring-within-7-days","guid":"","id":"","on":true},{"ruleId":"tailscale-device-started-advertising-subnet-routes","guid":"","id":"","on":true},{"ruleId":"tailscale-device-tailscale-ssh-newly-enabled","guid":"","id":"","on":true},{"ruleId":"tailscale-dns-nameservers-modified","guid":"","id":"","on":true},{"ruleId":"tailscale-exit-node-advertised-or-approved","guid":"","id":"","on":true},{"ruleId":"tailscale-external-shared-in-device-added","guid":"","id":"","on":true},{"ruleId":"tailscale-magicdns-disabled","guid":"","id":"","on":true},{"ruleId":"tailscale-mass-credential-revocation-in-short-window","guid":"","id":"","on":true},{"ruleId":"tailscale-new-api-access-token-or-oauth-client-created","guid":"","id":"","on":true},{"ruleId":"tailscale-oauth-client-or-api-key-created-with-write-scopes","guid":"","id":"","on":true},{"ruleId":"tailscale-policy-file-acl-modified","guid":"","id":"","on":true},{"ruleId":"tailscale-split-dns-configuration-modified","guid":"","id":"","on":true},{"ruleId":"tailscale-tailnet-lock-validation-failed","guid":"","id":"","on":true},{"ruleId":"tailscale-unauthorized-device-connected-to-control-plane","guid":"","id":"","on":true},{"ruleId":"tailscale-user-role-elevated-to-admin-or-owner","guid":"","id":"","on":true}]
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
