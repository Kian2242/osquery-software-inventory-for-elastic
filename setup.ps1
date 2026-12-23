<#
.SYNOPSIS
  Optional: sends the requests in console/*.txt for you. The manual method in the README does the same.

.DESCRIPTION
  Runs in Windows PowerShell 5.1 or PowerShell 7. Every change it makes comes from the console/*.txt
  files, so read those to see what will be sent. It checks everything first and stops before the
  first change if something is wrong. It never edits your agent policies. Running it again is safe.

  Add -WhatIf to run the checks and list the changes without making them.

.EXAMPLE
  .\setup.ps1 -Target Windows -PolicyId <agent policy ID> -ElasticsearchUrl https://es:9200 -KibanaUrl https://kibana:5601 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
  [Parameter(Mandatory)][ValidateSet('Windows', 'Docker', 'Kubernetes')][string]$Target,
  [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9_-]+$')][string]$PolicyId,
  [Parameter(Mandatory)][uri]$ElasticsearchUrl,
  # For a Kibana space other than the default, include it: https://kibana:5601/s/my-space
  [Parameter(Mandatory)][uri]$KibanaUrl,
  # Encoded API key. If left out, ELASTIC_API_KEY is used, and otherwise you are asked for it.
  [securestring]$ApiKey,
  # Kubernetes only: confirms the live query in docs/kubernetes.md listed your workloads.
  [switch]$PermissionsChecked
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

foreach ($u in $ElasticsearchUrl, $KibanaUrl) {
  if (-not $u.IsAbsoluteUri -or $u.Scheme -notin 'http', 'https') { throw "Not a full http(s) URL: $u" }
  if ($u.Scheme -eq 'http' -and -not $u.IsLoopback) { throw "$u would send your API key unencrypted. Use https." }
}
if ($Target -eq 'Kubernetes' -and -not $PermissionsChecked) {
  throw 'Apply kubernetes/agent-permissions.yaml and run the live query in docs/kubernetes.md first, then add -PermissionsChecked. Otherwise every package is later reported as newly installed.'
}
if ($PSVersionTable.PSVersion.Major -lt 6) {
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}
if (-not $ApiKey) {
  if ($env:ELASTIC_API_KEY) { $ApiKey = ConvertTo-SecureString $env:ELASTIC_API_KEY -AsPlainText -Force }
  else { $ApiKey = Read-Host 'Encoded API key' -AsSecureString }
}
$headers = @{
  Authorization = 'ApiKey ' + (New-Object Net.NetworkCredential('', $ApiKey)).Password
  'kbn-xsrf'    = 'setup'
}

# "kbn:" paths go to Kibana, as in Dev Tools. All others go to Elasticsearch.
function Send-Request([string]$Method, [string]$Path, [string]$Body, [switch]$AllowMissing) {
  if ($Path.StartsWith('kbn:')) { $url = "$KibanaUrl".TrimEnd('/') + $Path.Substring(4) }
  else { $url = "$ElasticsearchUrl".TrimEnd('/') + '/' + $Path.TrimStart('/') }
  $call = @{ Method = $Method; Uri = $url; Headers = $headers; UseBasicParsing = $true; MaximumRedirection = 0 }
  if ($Body) { $call.Body = [Text.Encoding]::UTF8.GetBytes($Body); $call.ContentType = 'application/json' }
  try { return Invoke-RestMethod @call }
  catch {
    $status = 0
    if ($_.Exception.PSObject.Properties['Response'] -and $_.Exception.Response) { $status = [int]$_.Exception.Response.StatusCode }
    if ($AllowMissing -and $status -eq 404) { return $null }
    throw "$Method $Path failed ($status). $($_.Exception.Message) $($_.ErrorDetails.Message)"
  }
}

# Reads a console file into requests, turning Dev Tools' triple-quoted strings into normal JSON.
function Read-Requests([string]$File) {
  $request = $null
  foreach ($line in Get-Content (Join-Path $PSScriptRoot "console/$File") -Encoding UTF8) {
    if ($line.StartsWith('#')) { continue }
    if ($line -cmatch '^(GET|PUT|POST|DELETE) (\S+)\s*$') {
      if ($request) { $request }
      $request = [pscustomobject]@{ Method = $Matches[1]; Path = $Matches[2]; Body = '' }
    }
    elseif ($request) { $request.Body += "$line`n" }
  }
  if ($request) { $request }
}
function ConvertTo-PlainJson([string]$Text) {
  $quote = { param($m) ConvertTo-Json -InputObject $m.Groups[1].Value -Compress }
  [regex]::Replace($Text, '(?s)"""(.*?)"""', $quote).Trim()
}

$hook = '_ingest/pipeline/logs-osquery_manager.result@custom'
$pack = "$($Target.ToLower())-system-audit"

# --- Checks. Nothing is changed here. ---
Write-Host 'Checking...'
$version = (Send-Request GET '/').version.number
Write-Host "  Elasticsearch $version"

$policy = (Send-Request GET "kbn:/api/fleet/agent_policies/$PolicyId").item
$osquery = @($policy.package_policies | Where-Object { $_.package.name -eq 'osquery_manager' })
if (-not $osquery) { throw "Add Osquery Manager to the agent policy '$($policy.name)' first." }
$granted = @($osquery | ForEach-Object { $_.additional_datastreams_permissions } | Where-Object { $_ -and 'logs-system_audit.package-*' -like $_ })
if (-not $granted) { throw "The reroute permission is missing on '$($policy.name)', so data would be lost. See 'Grant the reroute permission' in the README." }
if ($Target -eq 'Windows' -and @($policy.package_policies | Where-Object { $_.package.name -eq 'system_audit' })) {
  throw "Remove System Audit from '$($policy.name)'. Its collector fails on Windows."
}
Write-Host "  Agent policy '$($policy.name)' is ready"

$hooked = $false
$existing = Send-Request GET $hook -AllowMissing
if ($existing) {
  $steps = @($existing.PSObject.Properties | Select-Object -First 1 | ForEach-Object { $_.Value.processors })
  $hooked = [bool]@($steps | Where-Object { $_.pipeline.name -eq 'system-audit-osquery' })
  if (-not $hooked) {
    throw "You already have a pipeline named logs-osquery_manager.result@custom. Replacing it would remove your processing. Add the processor from request 4 in console/setup.txt to it, then run this again."
  }
}
$packs = (Send-Request GET 'kbn:/api/osquery/packs?page=1&pageSize=1000').data
$packExists = [bool]@($packs | Where-Object { $_.name -eq $pack })

# --- Changes. ---
$requests = @(Read-Requests 'setup.txt')
if ($Target -ne 'Windows') {
  $requests = @($requests | Where-Object { $_.Path -ne 'kbn:/api/osquery/packs' }) + @(Read-Requests "$($Target.ToLower())-setup.txt")
}
foreach ($r in $requests) {
  if ($r.Method -eq 'GET') { continue }
  $skip = switch -Regex ($r.Path) {
    '^kbn:/api/fleet/epm/packages/' { (Send-Request GET $r.Path -AllowMissing).item.status -eq 'installed'; break }
    '^kbn:/api/osquery/packs$' { $packExists; break }
    '@custom$' { $hooked; break }
    '^_ingest/' { $false; break }    # these belong to this project, so bring them up to date
    '^_transform/.+/_start$' {
      $state = (Send-Request GET ($r.Path -replace '_start$', '_stats') -AllowMissing).transforms
      [bool]@($state | Where-Object { $_.state -in 'started', 'indexing' }); break
    }
    default { [bool](Send-Request GET $r.Path -AllowMissing) }
  }
  if ($skip) { Write-Host "  Already there: $($r.Path)"; continue }
  if ($PSCmdlet.ShouldProcess($r.Path, $r.Method)) {
    $null = Send-Request $r.Method $r.Path (ConvertTo-PlainJson $r.Body).Replace('YOUR_AGENT_POLICY_ID', $PolicyId)
    Write-Host "  Done: $($r.Method) $($r.Path)"
  }
}

if ($packExists) { Write-Host "The pack '$pack' already existed and was not changed. To add a policy, edit it in Osquery > Packs." }
if ($WhatIfPreference) { Write-Host 'Nothing was changed.' }
else { Write-Host "Finished. First results arrive in about 20 minutes. See 'Check that it works' in the README." }
