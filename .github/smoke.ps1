# Exercises a built decruft.exe read-only, as a user would. Never runs `apply --yes`, `undo` or
# the helper. Meant for a fresh CI runner: it requires that no Decruft state exists yet.
param([Parameter(Mandatory)] [string] $Exe)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
[Console]::OutputEncoding = [Text.UTF8Encoding]::new()
$Exe = (Resolve-Path $Exe).Path

function Fail([string] $Message) { throw "smoke: $Message" }

function Invoke-Decruft {
    $stderr = New-TemporaryFile
    $stdout = & $Exe @args 2> $stderr
    $result = [pscustomobject]@{
        Code = $LASTEXITCODE
        Out  = $stdout -join "`n"
        Err  = (Get-Content -Raw $stderr) ?? ''
    }
    Remove-Item $stderr
    $result
}

# The state folder comes from the known-folder API, not %LOCALAPPDATA%, so it cannot be redirected;
# instead every command below must leave it absent.
$state = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Decruft'
if (Test-Path $state) { Fail "$state exists; run this on a machine without Decruft state" }

$r = Invoke-Decruft --version
if ($r.Code -ne 0 -or $r.Out -notmatch '^decruft \d+\.\d+\.\d+') { Fail "--version: $($r.Out)" }
Write-Host $r.Out

$r = Invoke-Decruft modules
if ($r.Code -ne 0) { Fail "modules exited $($r.Code)" }
$modules = @($r.Out -split "`n" | Where-Object { $_ -match '^\S' } | ForEach-Object { ($_ -split '\s+')[0] })
if ($modules.Count -lt 1) { Fail "modules listed nothing" }

$keys = 'module', 'rule', 'severity', 'title', 'subject', 'subject_id', 'detail', 'evidence'
$removable = $null
foreach ($module in $modules) {
    $r = Invoke-Decruft scan $module --json
    if ($r.Code -ne 0) { Fail "scan $module exited $($r.Code): $($r.Err)" }
    $findings = $r.Out | ConvertFrom-Json -AsHashtable -NoEnumerate
    if ($findings -isnot [array]) { Fail "scan $module --json is not a JSON array" }
    foreach ($finding in $findings) {
        $missing = $keys | Where-Object { -not $finding.ContainsKey($_) }
        if ($missing) { Fail "scan ${module}: a finding lacks $($missing -join ', ')" }
        if ($finding.module -ne $module) { Fail "scan ${module}: a finding of module $($finding.module)" }
        if ($finding.severity -notin 'info', 'low', 'medium', 'high') { Fail "scan ${module}: severity $($finding.severity)" }
        if (-not $removable -and $finding.remediation.available) { $removable = $finding }
    }
    Write-Host "scan ${module}: $($findings.Count) finding(s)"
}

$r = Invoke-Decruft plan certs 'no-such-subject'
if ($r.Code -ne 1 -or $r.Err -notmatch '^error: ' -or $r.Out -match 'Dry run') {
    Fail "plan of a missing subject: exit $($r.Code), stderr: $($r.Err)"
}

# Without --yes, apply only plans: on a real removable subject when the runner has one.
if ($removable) {
    $r = Invoke-Decruft apply $removable.module $removable.subject_id
    if ($r.Code -ne 1 -or $r.Out -notmatch 'Plan: ' -or $r.Err -notmatch 'nothing was changed') {
        Fail "apply without --yes: exit $($r.Code), stderr: $($r.Err)"
    }
    Write-Host "apply without --yes planned $($removable.module) $($removable.subject_id)"
} else {
    $r = Invoke-Decruft apply certs 'no-such-subject'
    if ($r.Code -ne 1) { Fail "apply of a missing subject exited $($r.Code)" }
    Write-Host 'apply without --yes: no removable finding on this runner, tried a missing subject'
}
$r = Invoke-Decruft history
if ($r.Code -ne 0 -or $r.Out -ne 'no removals') { Fail "history after apply: $($r.Out)" }

$r = Invoke-Decruft diff
if ($r.Code -ne 1 -or $r.Err -notmatch 'no baseline saved') { Fail "diff without a baseline: exit $($r.Code), stderr: $($r.Err)" }

$requests = @(
    @{ jsonrpc = '2.0'; id = 1; method = 'initialize'; params = @{
            protocolVersion = '2025-11-25'; capabilities = @{}; clientInfo = @{ name = 'smoke'; version = '0' } } }
    @{ jsonrpc = '2.0'; method = 'notifications/initialized' }
    @{ jsonrpc = '2.0'; id = 2; method = 'tools/list' }
    @{ jsonrpc = '2.0'; id = 3; method = 'tools/call'; params = @{ name = 'scan'; arguments = @{ module = 'leftovers'; limit = 2 } } }
) | ForEach-Object { $_ | ConvertTo-Json -Compress -Depth 10 }
$lines = @($requests | & $Exe mcp)
if ($LASTEXITCODE -ne 0) { Fail "mcp exited $LASTEXITCODE" }
$replies = foreach ($line in $lines) {
    try { $line | ConvertFrom-Json -AsHashtable } catch { Fail "mcp wrote a line that is not JSON: $line" }
}
if (($replies.id -join ',') -ne '1,2,3') { Fail "mcp replied to ids $($replies.id -join ',')" }
foreach ($reply in $replies) {
    if ($reply.jsonrpc -ne '2.0' -or -not $reply.ContainsKey('result')) { Fail "mcp reply $($reply.id): $($reply | ConvertTo-Json -Compress -Depth 10)" }
}
$tools = $replies[1].result.tools.name
if ('scan' -notin $tools -or 'apply' -in $tools) { Fail "mcp tools/list: $($tools -join ', ')" }
$scan = $replies[2].result
if ($scan.isError -or $scan.structuredContent.rows.Count -gt 2) { Fail "mcp scan: $($scan | ConvertTo-Json -Compress -Depth 10)" }
Write-Host "mcp: $($replies.Count) replies, tools: $($tools -join ', ')"

if (Test-Path $state) { Fail "$state was created" }
Write-Host 'smoke: ok'
