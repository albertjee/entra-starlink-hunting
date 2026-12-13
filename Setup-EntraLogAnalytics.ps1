#Requires -Version 7.0
<#
.SYNOPSIS
Routes Microsoft Entra logs to Log Analytics for this pack's Sentinel queries.
.DESCRIPTION
Preview prints the requested setup without contacting Azure. Apply creates or
reuses a workspace in an existing resource group and adds a tenant diagnostic
setting. Preflight runs the repository's schema query against the workspace.
ValidateQueries runs the Sentinel hunts and persistence audit, returning
only their result counts or errors. Sign in with Connect-AzAccount first.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [guid] $TenantId,
    [Parameter(Mandatory)] [guid] $SubscriptionId,
    [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $ResourceGroupName,
    [Parameter(Mandatory)] [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9-]{1,61}[a-zA-Z0-9]$')]
    [string] $WorkspaceName,
    [string] $Location,
    [ValidatePattern('^[a-zA-Z0-9_-]+$')] [string] $DiagnosticSettingName = 'entra-starlink-test',
    [switch] $IncludeUserRiskEvents,
    [ValidateSet('Preview', 'Apply', 'Preflight', 'ValidateQueries')] [string] $Mode = 'Preview'
)

$ErrorActionPreference = 'Stop'
$categories = @('SignInLogs', 'NonInteractiveUserSignInLogs', 'AuditLogs')
if ($IncludeUserRiskEvents) {
    $categories += 'UserRiskEvents'
}

if ($Mode -eq 'Preview') {
    [pscustomobject]@{
        Mode = $Mode
        TenantId = $TenantId
        SubscriptionId = $SubscriptionId
        ResourceGroup = $ResourceGroupName
        Workspace = $WorkspaceName
        LocationForNewWorkspace = $Location
        DiagnosticSetting = $DiagnosticSettingName
        TenantWideLogCategories = $categories -join ', '
    }
    return
}

$context = Get-AzContext
if ($context.Tenant.Id -ne $TenantId.ToString() -or
    $context.Subscription.Id -ne $SubscriptionId.ToString()) {
    throw 'The active Azure PowerShell context does not match the requested tenant and subscription. Sign in to both with Connect-AzAccount first.'
}

$workspace = Get-AzOperationalInsightsWorkspace -ResourceGroupName $ResourceGroupName -DefaultProfile $context |
    Where-Object Name -EQ $WorkspaceName

if ($Mode -in @('Preflight', 'ValidateQueries') -and -not $workspace) {
    throw "Workspace '$WorkspaceName' was not found in '$ResourceGroupName'."
}

if ($Mode -eq 'Preflight') {
    $query = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'queries/preflight/verify-sentinel-schema.kql')
    $result = Invoke-AzOperationalInsightsQuery -WorkspaceId $workspace.CustomerId -Query $query -DefaultProfile $context
    $rows = @($result.Results)
    if ($result.Error -or $rows.Count -eq 0) {
        throw "Preflight returned incomplete results. Confirm that the log tables exist. $($result.Error)"
    }
    $rows | Select-Object TableName, ColumnName, ExpectedType, ActualType, Required, Status
    if ($rows.Status -contains 'MISSING' -or $rows.Status -contains 'TYPE_MISMATCH') {
        Write-Warning 'The preflight found missing required columns or type mismatches. Review the status rows before relying on detections.'
    }
    return
}

if ($Mode -eq 'ValidateQueries') {
    $queryFiles = @(
        'queries/sentinel/starlink-hop-vs-replay.kql'
        'queries/sentinel/same-session-ip-hop-sentinel.kql'
        'queries/remediation/post-hop-persistence-audit.kql'
    )
    $failedQueries = 0
    foreach ($queryFile in $queryFiles) {
        try {
            $query = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot $queryFile)
            $countQuery = $query + "`n| summarize MatchingRows = count()"
            $result = Invoke-AzOperationalInsightsQuery -WorkspaceId $workspace.CustomerId -Query $countQuery -DefaultProfile $context
            $rows = @($result.Results)
            if ($result.Error -or $rows.Count -ne 1 -or $null -eq $rows[0].MatchingRows) {
                throw "Query did not return a complete count. $($result.Error)"
            }
            [pscustomobject]@{ Query = $queryFile; Status = 'OK'; MatchingRows = [long]$rows[0].MatchingRows; Error = $null }
        }
        catch {
            $failedQueries++
            [pscustomobject]@{ Query = $queryFile; Status = 'ERROR'; MatchingRows = $null; Error = $_.Exception.Message }
        }
    }
    if ($failedQueries) {
        throw "$failedQueries live queries failed. Review the errors above."
    }
    return
}

$settingPath = "/providers/Microsoft.AADIAM/diagnosticSettings/${DiagnosticSettingName}?api-version=2017-04-01"
$existing = Invoke-AzRestMethod -Path $settingPath -Method GET -DefaultProfile $context
switch ([int]$existing.StatusCode) {
    200 {
        $setting = $existing.Content | ConvertFrom-Json
        $enabledCategories = @($setting.properties.logs | Where-Object enabled | ForEach-Object category)
        $missingCategories = @($categories | Where-Object { $_ -notin $enabledCategories })
        if (-not $workspace -or $setting.properties.workspaceId -ne $workspace.ResourceId -or $missingCategories.Count) {
            throw "Diagnostic setting '$DiagnosticSettingName' already exists with a different destination or category configuration. Review it in Entra before proceeding."
        }
        Write-Host "Diagnostic setting '$DiagnosticSettingName' already sends the requested categories to '$WorkspaceName'."
        return
    }
    404 {}
    default {
        throw "Unable to read the Entra diagnostic setting (HTTP $($existing.StatusCode)). $($existing.Content)"
    }
}

if (-not $workspace) {
    if (-not $Location) {
        throw "Workspace '$WorkspaceName' does not exist. Supply -Location to create it in the existing resource group."
    }
    $workspaceParameters = @{
        ResourceGroupName = $ResourceGroupName
        Name = $WorkspaceName
        Location = $Location
        Sku = 'PerGB2018'
        DefaultProfile = $context
    }
    $workspace = New-AzOperationalInsightsWorkspace @workspaceParameters
}

$payload = @{
    properties = @{
        workspaceId = $workspace.ResourceId
        logs = @($categories | ForEach-Object { @{ category = $_; enabled = $true } })
    }
} | ConvertTo-Json -Depth 5 -Compress

$response = Invoke-AzRestMethod -Path $settingPath -Method PUT -Payload $payload -DefaultProfile $context
if ([int]$response.StatusCode -eq 409 -and $response.Content -match 'not registered to use\s+microsoft\.insights') {
    throw "Subscription '$SubscriptionId' must register Microsoft.Insights. In the same Azure PowerShell context, run Register-AzResourceProvider -ProviderNamespace Microsoft.Insights. Retry Apply once the provider is registered. Apply will reuse the workspace if it already exists."
}
if ([int]$response.StatusCode -notin @(200, 201)) {
    throw "Entra diagnostic setting creation failed (HTTP $($response.StatusCode)). The workspace may already exist. $($response.Content)"
}

Write-Host "Configured '$DiagnosticSettingName' to send tenant logs to '$WorkspaceName'."
Write-Host 'Generate a fresh sign-in and run again with -Mode Preflight after the logs arrive.'
