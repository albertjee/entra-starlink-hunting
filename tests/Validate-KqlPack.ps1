#Requires -Version 7.0
<#
.SYNOPSIS
    Validates structure, KQL schema separation, and relative links for entra-starlink-hunting.
.DESCRIPTION
    Static checks only: required files, placeholder hygiene, Sentinel vs. Defender XDR
    schema isolation, and README links. It does not execute KQL, prove KQL syntax, or
    replace live getschema checks. Run queries/preflight/*.kql in a tenant for that.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$RepoRoot = (Resolve-Path -LiteralPath (Join-Path -Path $PSScriptRoot -ChildPath "..")).Path
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$failures = [System.Collections.Generic.List[string]]::new()
$passed   = 0

function Assert-Check([bool]$Condition, [string]$PassMessage, [string]$FailMessage) {
    if ($Condition) {
        Write-Host "[PASS] $PassMessage" -ForegroundColor Green
        $script:passed++
    }
    else {
        Write-Host "[FAIL] $FailMessage" -ForegroundColor Red
        $script:failures.Add($FailMessage)
    }
}

# 1. Required files check
$requiredFiles = @(
    "README.md",
    "LICENSE",
    "queries/preflight/verify-sentinel-schema.kql",
    "queries/preflight/verify-xdr-schema.kql",
    "queries/sentinel/starlink-hop-vs-replay.kql",
    "queries/sentinel/same-session-ip-hop-sentinel.kql",
    "queries/defender-xdr/starlink-device-posture-hunt.kql",
    "queries/defender-xdr/starlink-alert-correlation.kql",
    "queries/defender-xdr/same-session-ip-hop-xdr.kql",
    "queries/remediation/post-hop-persistence-audit.kql",
    "docs/conditional-access-blueprint.md",
    "docs/soc-triage-playbook.md",
    "tests/Validate-KqlPack.ps1"
)

foreach ($relPath in $requiredFiles) {
    $fullPath = Join-Path -Path $RepoRoot -ChildPath $relPath
    $existsAndNonEmpty = (Test-Path -LiteralPath $fullPath -PathType Leaf) -and ((Get-Item -LiteralPath $fullPath).Length -gt 0)
    Assert-Check $existsAndNonEmpty "Exists and non-empty: $relPath" "Missing or empty required file: $relPath"
}

# 2. Placeholder hygiene across all .kql files
$kqlFiles = Get-ChildItem -Path (Join-Path $RepoRoot "queries") -Filter "*.kql" -Recurse -File -ErrorAction SilentlyContinue
$forbiddenPlaceholders = @('\bTODO\b', '\bFIXME\b', '<tenant>', 'example\.com')

foreach ($kql in $kqlFiles) {
    $content = Get-Content -LiteralPath $kql.FullName -Raw
    $relName = [System.IO.Path]::GetRelativePath($RepoRoot, $kql.FullName)
    $hit = $forbiddenPlaceholders | Where-Object { $content -match $_ }
    Assert-Check ($null -eq $hit -or $hit.Count -eq 0) "No placeholder tokens in $relName" "Forbidden placeholder pattern ($($hit -join ', ')) found in $relName"
}

# 3. Sentinel vs. Defender XDR schema isolation
# queries/preflight/*.kql are intentionally excluded: they inspect both schemas by design.
$sentinelFiles = foreach ($directory in 'queries/sentinel', 'queries/remediation') {
    Get-ChildItem -LiteralPath (Join-Path $RepoRoot $directory) -Filter '*.kql' -File
}
$xdrOnlyTokens = @('\bEntraIdSignInEvents\b', '\bAccountUpn\b', '\bEntraIdDeviceId\b', '\bNetworkAutonomousSystemNumber\b')

foreach ($sf in $sentinelFiles) {
    $content = Get-Content -LiteralPath $sf.FullName -Raw
    $relName = [System.IO.Path]::GetRelativePath($RepoRoot, $sf.FullName)
    $leaks = $xdrOnlyTokens | Where-Object { $content -match $_ }
    Assert-Check ($null -eq $leaks -or $leaks.Count -eq 0) "Clean Sentinel schema in $relName" "XDR-only column leaked into Sentinel query ${relName}: $($leaks -join ', ')"
}

$xdrFiles = Get-ChildItem -Path (Join-Path $RepoRoot "queries/defender-xdr") -Filter "*.kql" -File -ErrorAction SilentlyContinue
$sentinelOnlyTokens = @('\bTimeGenerated\b', '\bUserPrincipalName\b', 'DeviceDetail\.')

foreach ($xf in $xdrFiles) {
    $content = Get-Content -LiteralPath $xf.FullName -Raw
    $relName = [System.IO.Path]::GetRelativePath($RepoRoot, $xf.FullName)
    $leaks = $sentinelOnlyTokens | Where-Object { $content -match $_ }
    Assert-Check ($null -eq $leaks -or $leaks.Count -eq 0) "Clean Defender XDR schema in $relName" "Sentinel-only column leaked into XDR query ${relName}: $($leaks -join ', ')"
}

# 4. Relative Markdown link verification in README.md
$readmePath = Join-Path -Path $RepoRoot -ChildPath "README.md"
if (Test-Path -LiteralPath $readmePath -PathType Leaf) {
    $readmeText = Get-Content -LiteralPath $readmePath -Raw
    $linkMatches = [regex]::Matches($readmeText, '\[[^\]]+\]\(([^)#\s]+)(?:#[^)]+)?\)')
    foreach ($m in $linkMatches) {
        $target = $m.Groups[1].Value
        if ($target -match '^(https?|mailto):') { continue }
        $resolvedTarget = Join-Path -Path $RepoRoot -ChildPath $target
        Assert-Check (Test-Path -LiteralPath $resolvedTarget) "README link resolves: $target" "Broken relative link in README.md: $target"
    }
}

# 5. Parse the public setup and validation scripts without executing them.
$powerShellFiles = @(Get-Item -LiteralPath (Join-Path $RepoRoot 'Setup-EntraLogAnalytics.ps1')) +
    @(Get-ChildItem -LiteralPath (Join-Path $RepoRoot 'tests') -Filter '*.ps1' -File)
foreach ($file in $powerShellFiles) {
    $parseErrors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$parseErrors)
    $relativePath = [System.IO.Path]::GetRelativePath($RepoRoot, $file.FullName)
    $messages = $parseErrors | ForEach-Object { $_.Message }
    Assert-Check ($parseErrors.Count -eq 0) "PowerShell parses: $relativePath" "Invalid PowerShell in ${relativePath}: $($messages -join '; ')"
}

Write-Host "`nREMINDER: These checks are static (structure, placeholders, schema isolation, links, PowerShell syntax)." -ForegroundColor Yellow
Write-Host "They do not execute KQL or prove syntax. Run queries/preflight/*.kql with getschema in a tenant before deploying." -ForegroundColor Yellow
Write-Host "`nValidation Summary: $passed passed, $($failures.Count) failed." -ForegroundColor Cyan
if ($failures.Count -gt 0) {
    throw "KQL Pack validation failed with $($failures.Count) error(s)."
}
