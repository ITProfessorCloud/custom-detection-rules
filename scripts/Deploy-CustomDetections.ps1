<#
  Deploys every custom detection in a folder of Graph JSON files to Microsoft Defender XDR.
  Made by the IT Professor rule converter. Runs on a laptop or in a pipeline (GitHub Actions, Azure DevOps, anything with PowerShell 7).

  For each file it runs the query in Advanced Hunting and checks the results have every column the rule uses.
  With -TestOnly it stops there (use it on pull requests). Without it, it creates the rules that pass,
  or updates them in place when a rule with the same ID already exists. It never deletes anything.

  Sign-in:
    - In a pipeline, put a Microsoft Graph access token in the GRAPH_TOKEN environment variable
      (the GitHub workflow gets one from the workload identity with az account get-access-token).
    - Without GRAPH_TOKEN it uses the Microsoft.Graph.Authentication module and signs you in.
  Exit code 1 when any rule fails, so the pipeline goes red.
#>
param(
  [string]$Path = (Join-Path $PSScriptRoot '../detections'),
  [switch]$TestOnly
)
$ErrorActionPreference = 'Stop'
$base = 'https://graph.microsoft.com'
$token = $env:GRAPH_TOKEN
if (-not $token) {
  $need = @('ThreatHunting.Read.All'); if (-not $TestOnly) { $need += 'CustomDetection.ReadWrite.All' }
  $ctx = Get-MgContext
  if (-not $ctx -or @($need | Where-Object { $ctx.Scopes -notcontains $_ }).Count) { Connect-MgGraph -Scopes $need -NoWelcome }
}
function Invoke-Graph([string]$Method, [string]$Uri, $Body) {
  if ($token) {
    $p = @{ Method = $Method; Uri = $(if ($Uri -like 'https://*') { $Uri } else { $base + $Uri }); Headers = @{ Authorization = "Bearer $token" }; ContentType = 'application/json' }
    if ($Body) { $p.Body = [Text.Encoding]::UTF8.GetBytes($Body) }
    return Invoke-RestMethod @p
  }
  if ($Body) { return Invoke-MgGraphRequest -Method $Method -Uri $Uri -Body $Body -ContentType 'application/json' -OutputType PSObject }
  return Invoke-MgGraphRequest -Method $Method -Uri $Uri -OutputType PSObject
}
function Get-ErrorText($e) { if ($e.ErrorDetails -and $e.ErrorDetails.Message) { $e.ErrorDetails.Message } else { $e.Exception.Message } }

$files = @(Get-ChildItem -Path $Path -Filter *.json | Sort-Object Name)
if (-not $files.Count) { Write-Host "No .json files in $Path"; exit 0 }
$uri = '/beta/security/rules/detectionRules'
$existing = @()
if (-not $TestOnly) { $next = $uri; while ($next) { $page = Invoke-Graph GET $next; $existing += @($page.value); $next = $page.'@odata.nextLink' } }

$failed = 0; $changed = 0
foreach ($f in $files) {
  $json = Get-Content -Raw -Encoding UTF8 $f.FullName
  try { $rule = $json | ConvertFrom-Json } catch { Write-Host "FAIL  $($f.Name): not valid JSON"; $failed++; continue }
  $name = "$($rule.displayName) ($($f.Name))"
  try {
    # Defender allows only so many queries a minute: on 429, wait and try again (up to 6 times)
    for ($try = 1; ; $try++) {
      try { $t = Invoke-Graph POST '/v1.0/security/runHuntingQuery' (@{ Query = $rule.queryCondition.queryText } | ConvertTo-Json); break }
      catch { if ($try -ge 6 -or "$(Get-ErrorText $_) $($_.Exception.Message)" -notmatch '429|TooManyRequests|throttl|Too Many Requests') { throw }; Write-Host "      Throttled, waiting $(30 * $try) seconds..."; Start-Sleep -Seconds (30 * $try) }
    }
  } catch { Write-Host "FAIL  $name"; Write-Host "      The query doesn't run in Advanced Hunting: $(Get-ErrorText $_)"; $failed++; continue }
  $cols = @($t.schema | ForEach-Object { $_.name })
  $da = $rule.detectionAction; $at = $da.alertTemplate; $need = @()
  foreach ($set in @($at.entityMappings, $da.automatedActions)) {
    if ($set) { foreach ($k in $set.PSObject.Properties) { foreach ($m in @($k.Value)) { $need += @($m.PSObject.Properties | Where-Object { $_.Name -like '*Column' } | ForEach-Object { $_.Value }) } } }
  }
  if ($at.customDetails) { $need += @($at.customDetails.PSObject.Properties | ForEach-Object { $_.Value }) }
  $need += @([regex]::Matches(($at.title + ' ' + $at.description), '\{\{\s*(\w+)\s*\}\}') | ForEach-Object { $_.Groups[1].Value })
  $missing = @($need | Sort-Object -Unique | Where-Object { $cols -notcontains $_ })
  if ($missing.Count) { Write-Host "FAIL  $name"; Write-Host "      The rule uses $($missing -join ', '), but the query results have no column with that name."; $failed++; continue }
  Write-Host "PASS  $name  [$(@($t.results).Count) rows]"
  if ($TestOnly) { continue }
  try {
    $id = $rule.id
    if (@($existing | Where-Object { $_.id -eq $id }).Count) {
      $rule.PSObject.Properties.Remove('id')
      Invoke-Graph PATCH "$uri/$([uri]::EscapeDataString($id))" ($rule | ConvertTo-Json -Depth 20) | Out-Null
      Write-Host "      Updated"
    } else {
      Invoke-Graph POST $uri $json | Out-Null
      Write-Host "      Created"
    }
    $changed++
  } catch { Write-Host "      Defender said no: $(Get-ErrorText $_)"; $failed++ }
}
Write-Host ""
Write-Host "$($files.Count) rule(s): $failed failed$(if (-not $TestOnly) { ", $changed created or updated" })."
if ($failed) { exit 1 }
