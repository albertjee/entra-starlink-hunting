#Requires -Version 7.0
param([switch] $CheckDefaultConfirmation)

$ErrorActionPreference = 'Stop'
$setup = Join-Path (Split-Path -Parent $PSScriptRoot) 'Setup-EntraLogAnalytics.ps1'
$target = @{
    TenantId = '00000000-0000-4000-8000-000000000001'
    SubscriptionId = '00000000-0000-4000-8000-000000000002'
    ResourceGroupName = 'rg-example'
    WorkspaceName = 'law-example'
    Location = 'eastus'
}
$state = @{ Workspace = $null; Destination = $null; ActiveTenant = $target.TenantId; Writes = [System.Collections.Generic.List[string]]::new() }

function Get-AzContext {
    @{ Tenant = @{ Id = $state.ActiveTenant }; Subscription = @{ Id = $target.SubscriptionId } }
}
function Get-AzOperationalInsightsWorkspace { $state.Workspace }
function New-AzOperationalInsightsWorkspace {
    $state.Writes.Add('Create')
    $state.Workspace = [pscustomobject]@{ Name = $target.WorkspaceName; ResourceId = '/workspace/example' }
    $state.Workspace
}
function Invoke-AzRestMethod {
    param($Path, $Method, $Payload, $DefaultProfile)
    if ($Method -eq 'PUT') {
        $state.Writes.Add('PUT')
        $state.Destination = ($Payload | ConvertFrom-Json).properties.workspaceId
        return @{ StatusCode = 201 }
    }
    if (-not $state.Destination) { return @{ StatusCode = 404 } }
    $logs = @('SignInLogs', 'NonInteractiveUserSignInLogs', 'AuditLogs', 'UserRiskEvents') |
        ForEach-Object { @{ category = $_; enabled = $true } }
    $content = @{ properties = @{ workspaceId = $state.Destination; logs = @($logs) } } | ConvertTo-Json -Depth 5
    @{ StatusCode = 200; Content = $content }
}

if ($CheckDefaultConfirmation) {
    $ConfirmPreference = 'High'
    foreach ($workspaceExists in $false, $true) {
        if ($workspaceExists) {
            $state.Workspace = [pscustomobject]@{ Name = $target.WorkspaceName; ResourceId = '/workspace/example' }
        }
        try {
            & $setup @target -Mode Apply
            throw 'Expected Apply to request confirmation.'
        } catch {
            if ($_.Exception.Message -notmatch 'NonInteractive' -or $state.Writes.Count) { throw }
        }
    }
    'Both writes require confirmation at the default preference.'
    return
}

& (Join-Path $PSHOME 'pwsh') -NoProfile -NonInteractive -File $PSCommandPath -CheckDefaultConfirmation
if ($LASTEXITCODE -ne 0) { throw 'Default confirmation check failed.' }

& $setup @target | Out-Null
& $setup @target -Mode Apply -WhatIf
if ($state.Writes.Count) { throw 'Preview or WhatIf attempted an Azure write.' }

& $setup @target -Mode Apply -Confirm:$false
& $setup @target -Mode Apply -Confirm:$false
if (($state.Writes -join ',') -ne 'Create,PUT') { throw 'Apply and its retry did not produce exactly one Create and one PUT.' }

$existingWorkspace = $state.Workspace
$state.Workspace = $null
try {
    & $setup @target -Mode Apply -Confirm:$false
    throw 'Expected a missing workspace error.'
} catch {
    if ($_.Exception.Message -notmatch 'was not found') { throw }
}
$state.Workspace = $existingWorkspace
$state.Destination = '/workspace/other'
try {
    & $setup @target -Mode Apply -Confirm:$false
    throw 'Expected a destination mismatch error.'
} catch {
    if ($_.Exception.Message -notmatch 'different workspace') { throw }
}
$state.ActiveTenant = '00000000-0000-4000-8000-000000000003'
try {
    & $setup @target -Mode Apply -Confirm:$false
    throw 'Expected a tenant mismatch error.'
} catch {
    if ($_.Exception.Message -notmatch 'context does not match') { throw }
}
if (($state.Writes -join ',') -ne 'Create,PUT') { throw 'A rejected setup attempted an Azure write.' }
'Setup safety checks passed.'
