#Requires -Version 7.0
<#
.SYNOPSIS
Runs the Sentinel schema, live query, and synthetic checks against an existing workspace.
.DESCRIPTION
Use a signed-in Azure PowerShell session. By default, the runner uses the active
tenant and subscription. Supply both IDs to pin the target across reruns.
.EXAMPLE
& .\tests\Invoke-SentinelValidation.ps1 -ResourceGroupName 'my-resource-group' -WorkspaceName 'my-workspace'
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $ResourceGroupName,
    [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $WorkspaceName,
    [guid] $TenantId,
    [guid] $SubscriptionId
)

$ErrorActionPreference = 'Stop'
$hasTenant = $PSBoundParameters.ContainsKey('TenantId')
$hasSubscription = $PSBoundParameters.ContainsKey('SubscriptionId')
if ($hasTenant -ne $hasSubscription) {
    throw 'Supply both TenantId and SubscriptionId to pin the Azure context.'
}
if (-not $hasTenant) {
    $context = Get-AzContext
    if (-not $context.Tenant.Id -or -not $context.Subscription.Id) {
        throw 'No active Azure tenant and subscription. Sign in with Connect-AzAccount and rerun validation.'
    }
    $TenantId = $context.Tenant.Id
    $SubscriptionId = $context.Subscription.Id
}

$setup = Join-Path (Split-Path -Parent $PSScriptRoot) 'Setup-EntraLogAnalytics.ps1'
$workspace = @{
    TenantId = $TenantId
    SubscriptionId = $SubscriptionId
    ResourceGroupName = $ResourceGroupName
    WorkspaceName = $WorkspaceName
}

Write-Host "`nPreflight for $WorkspaceName"
$schema = @(& $setup @workspace -Mode Preflight)
$schema | Format-Table -AutoSize | Out-Host
if ($schema.Count -eq 0 -or $schema.Status -contains 'MISSING' -or $schema.Status -contains 'TYPE_MISMATCH') {
    throw 'Sentinel schema preflight failed. Review the schema results before running the hunts.'
}

Write-Host "`nLive query counts"
& $setup @workspace -Mode ValidateQueries | Format-Table -AutoSize | Out-Host

Write-Host "`nSynthetic hunt and audit checks"
& $setup @workspace -Mode ValidateSamples | Format-Table -AutoSize | Out-Host

Write-Host "`nSentinel validation passed for $WorkspaceName."
