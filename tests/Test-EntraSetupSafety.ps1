#Requires -Version 7.0
param([switch] $CheckDefaultConfirmation, [switch] $CheckDeclinedConfirmation)

$ErrorActionPreference = 'Stop'
$setup = Join-Path (Split-Path -Parent $PSScriptRoot) 'Setup-EntraLogAnalytics.ps1'
$target = @{
    TenantId = '00000000-0000-4000-8000-000000000001'
    SubscriptionId = '00000000-0000-4000-8000-000000000002'
    ResourceGroupName = 'rg-example'
    WorkspaceName = 'law-example'
    Location = 'eastus'
}
function New-TestState {
    @{
        Workspace = $null
        Destination = $null
        Logs = @()
        ActiveTenant = $target.TenantId
        ActiveSubscription = $target.SubscriptionId
        ProviderState = 'Registered'
        ProviderError = $false
        PutStatus = 201
        DestinationAfterCreate = $null
        ReadsAfterPut = [System.Collections.Generic.Queue[object]]::new()
        Writes = [System.Collections.Generic.List[string]]::new()
        Calls = [System.Collections.Generic.List[string]]::new()
    }
}

$state = New-TestState
$exampleWorkspace = [pscustomobject]@{ Name = $target.WorkspaceName; ResourceId = '/workspace/example' }

function Get-AzContext {
    @{ Tenant = @{ Id = $state.ActiveTenant }; Subscription = @{ Id = $state.ActiveSubscription } }
}
function Get-AzOperationalInsightsWorkspace { $state.Workspace }
function Get-AzResourceProvider {
    param($ProviderNamespace, $DefaultProfile)
    $state.Calls.Add('Provider')
    if ($ProviderNamespace -ne 'Microsoft.Insights' -or $DefaultProfile.Subscription.Id -ne $target.SubscriptionId) {
        throw 'Provider lookup used the wrong namespace or subscription context.'
    }
    if ($state.ProviderError) { throw 'AuthorizationFailed' }
    @{ RegistrationState = $state.ProviderState }
}
function New-AzOperationalInsightsWorkspace {
    $state.Calls.Add('Create')
    $state.Writes.Add('Create')
    $state.Workspace = $exampleWorkspace
    if ($state.DestinationAfterCreate) { $state.Destination = $state.DestinationAfterCreate }
    $state.Workspace
}
function Invoke-AzRestMethod {
    param($Path, $Method, $Payload, $DefaultProfile, [switch] $WhatIf, [switch] $Confirm)
    $state.Calls.Add($Method)
    if ($Method -eq 'PUT') {
        $state.Writes.Add('PUT')
        if ($state.PutStatus -notin @(200, 201)) {
            return @{ StatusCode = $state.PutStatus; Content = 'Setting could not be written.' }
        }
        $setting = ($Payload | ConvertFrom-Json).properties
        $state.Destination = $setting.workspaceId
        $state.Logs = $setting.logs
        return @{ StatusCode = $state.PutStatus }
    }
    if (-not $state.Destination) { return @{ StatusCode = 404 } }
    if ($state.ReadsAfterPut.Count) { return $state.ReadsAfterPut.Dequeue() }
    $content = @{ properties = @{ workspaceId = $state.Destination; logs = $state.Logs } } | ConvertTo-Json -Depth 5
    @{ StatusCode = 200; Content = $content }
}
function Start-Sleep {
    param($Seconds)
    $state.Calls.Add("Wait $Seconds")
}

function Assert-ApplyFailure {
    param([string] $ExpectedMessage)
    try {
        & $setup @target -Mode Apply -Confirm:$false
    }
    catch {
        if ($_.Exception.Message -notmatch $ExpectedMessage) { throw }
        return
    }
    throw "Expected Apply to fail with '$ExpectedMessage'."
}

function Assert-Writes {
    param([string] $ExpectedWrites)
    $actual = $state.Writes -join ','
    if ($actual -ne $ExpectedWrites) { throw "Expected writes '$ExpectedWrites', got '$actual'." }
}

if ($CheckDefaultConfirmation) {
    $ConfirmPreference = 'High'
    foreach ($workspaceExists in $false, $true) {
        if ($workspaceExists) {
            $state.Workspace = $exampleWorkspace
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

if ($CheckDeclinedConfirmation) {
    $ConfirmPreference = 'High'
    $output = & $setup @target -Mode Apply 6>&1 | Out-String
    if ($output -notmatch 'Workspace creation was declined') { throw 'Expected a workspace creation cancellation message.' }
    Assert-Writes ''
    $state.Workspace = $exampleWorkspace
    $output = & $setup @target -Mode Apply 6>&1 | Out-String
    if ($output -notmatch 'diagnostic setting write was declined.*Existing workspace') { throw 'Expected a cancellation message for the existing workspace.' }
    Assert-Writes ''
    $state.Workspace = $null
    $output = & $setup @target -Mode Apply 6>&1 | Out-String
    if ($output -notmatch 'created.*diagnostic setting write was declined') { throw 'Expected a cancellation message that reports the created workspace.' }
    Assert-Writes 'Create'
    return
}

$pwsh = Join-Path $PSHOME 'pwsh'
& $pwsh -NoProfile -NonInteractive -File $PSCommandPath -CheckDefaultConfirmation
if ($LASTEXITCODE -ne 0) { throw 'Default confirmation check failed.' }
'N', 'N', 'Y', 'N' | & $pwsh -NoProfile -File $PSCommandPath -CheckDeclinedConfirmation
if ($LASTEXITCODE -ne 0) { throw 'Declined confirmation check failed.' }

& $setup @target | Out-Null
& $setup @target -Mode Apply -WhatIf
Assert-Writes ''
if ($state.Calls -contains 'Provider') { throw 'Preview or WhatIf checked provider registration.' }

$state = New-TestState
$state.ProviderState = 'NotRegistered'
Assert-ApplyFailure 'NotRegistered.*Register-AzResourceProvider.*Retry Apply'
Assert-Writes ''
$state.ProviderError = $true
$state.Workspace = $exampleWorkspace
Assert-ApplyFailure 'Could not check Microsoft.Insights registration.*AuthorizationFailed'
Assert-Writes ''

$state = New-TestState
$state.ReadsAfterPut.Enqueue(@{ StatusCode = 404 })
$state.ReadsAfterPut.Enqueue(@{ StatusCode = 200; Content = '{"properties":{"workspaceId":"/workspace/example","logs":[]}}' })
$state.ReadsAfterPut.Enqueue(@{ StatusCode = 404 })
& $setup @target -Mode Apply -Confirm:$false
if (($state.Calls -join ',') -ne 'GET,Provider,Create,GET,PUT,GET,Wait 5,GET,Wait 10,GET,Wait 20,GET') {
    throw "Expected registration before writes and bounded readback retries. Calls: $($state.Calls -join ',')."
}
$state.ProviderError = $true
& $setup @target -Mode Apply -Confirm:$false
Assert-Writes 'Create,PUT'
& $setup @target -Mode Apply -WhatIf
Assert-Writes 'Create,PUT'

$state.Workspace = $null
Assert-ApplyFailure 'was not found'
$state.Workspace = $exampleWorkspace
$state.Destination = '/workspace/other'
Assert-ApplyFailure 'different workspace'
$state.ActiveTenant = '00000000-0000-4000-8000-000000000003'
Assert-ApplyFailure 'context does not match'
$state.ActiveTenant = $target.TenantId
$state.ActiveSubscription = '00000000-0000-4000-8000-000000000003'
Assert-ApplyFailure 'context does not match'
Assert-Writes 'Create,PUT'

$state = New-TestState
$state.DestinationAfterCreate = '/workspace/other'
Assert-ApplyFailure 'different workspace.*Workspace.*created.*write attempted: False.*Readback verified: False'
Assert-Writes 'Create'

$state = New-TestState
$state.PutStatus = 503
Assert-ApplyFailure 'HTTP 503.*Workspace.*created.*write attempted: True.*Readback verified: False'
Assert-Writes 'Create,PUT'
$state.PutStatus = 201
& $setup @target -Mode Apply -Confirm:$false
Assert-Writes 'Create,PUT,PUT'

$state = New-TestState
$state.Workspace = $exampleWorkspace
foreach ($attempt in 1..4) {
    $state.ReadsAfterPut.Enqueue(@{ StatusCode = 404 })
}
Assert-ApplyFailure 'could not be verified after four reads.*Workspace.*reused.*write attempted: True.*Readback verified: False'
if (($state.Calls -join ',') -ne 'GET,Provider,GET,PUT,GET,Wait 5,GET,Wait 10,GET,Wait 20,GET') {
    throw "Expected exactly four readback attempts. Calls: $($state.Calls -join ',')."
}
& $setup @target -Mode Apply -Confirm:$false
Assert-Writes 'PUT'

$state = New-TestState
$state.Workspace = $exampleWorkspace
$state.ReadsAfterPut.Enqueue(@{ StatusCode = 200; Content = '{"properties":{"workspaceId":"/workspace/other"}}' })
Assert-ApplyFailure 'different workspace.*Workspace.*reused.*write attempted: True.*Readback verified: False'
if (($state.Calls -join ',') -ne 'GET,Provider,GET,PUT,GET') {
    throw "Expected readback to stop immediately on a destination mismatch. Calls: $($state.Calls -join ',')."
}
Assert-Writes 'PUT'
'Setup safety checks passed.'
