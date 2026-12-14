#Requires -Version 7.0
<#
.SYNOPSIS
Routes Microsoft Entra logs to Log Analytics for this pack's Sentinel queries.
.DESCRIPTION
Preview prints the requested setup without contacting Azure. Apply creates or
reuses a workspace in an existing resource group and adds a tenant diagnostic
setting. Preflight runs the repository's schema query against the workspace.
Apply requests confirmation for workspace creation and tenant log export.
Use Apply with -WhatIf to inspect both operations without making either write.
Apply checks Microsoft.Insights registration before writing and verifies the
diagnostic setting after configuring log export.
Apply includes UserRiskEvents by default because both Sentinel hunts require it.
ValidateQueries runs the Sentinel hunts and persistence audit, returning
only their result counts or errors. Sign in with Connect-AzAccount first.
ValidateSamples tests both Sentinel hunts and the persistence audit with synthetic data.
ValidateXdrSamples tests the Defender XDR hunt logic with synthetic data in Log Analytics.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)] [guid] $TenantId,
    [Parameter(Mandatory)] [guid] $SubscriptionId,
    [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string] $ResourceGroupName,
    [Parameter(Mandatory)] [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9-]{1,61}[a-zA-Z0-9]$')]
    [string] $WorkspaceName,
    [string] $Location,
    [ValidatePattern('^[a-zA-Z0-9_-]+$')] [string] $DiagnosticSettingName = 'entra-starlink-test',
    [switch] $IncludeUserRiskEvents = $true,
    [ValidateSet('Preview', 'Apply', 'Preflight', 'ValidateQueries', 'ValidateSamples', 'ValidateXdrSamples')] [string] $Mode = 'Preview'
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

if ($Mode -in @('Preflight', 'ValidateQueries', 'ValidateSamples', 'ValidateXdrSamples') -and -not $workspace) {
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

if ($Mode -in @('ValidateSamples', 'ValidateXdrSamples')) {
    $sampleFile = if ($Mode -eq 'ValidateXdrSamples') { 'Validate-XdrSample.ps1' } else { 'Validate-SentinelSample.ps1' }
    $sampleTest = Join-Path $PSScriptRoot "tests/$sampleFile"
    & $sampleTest -WorkspaceId $workspace.CustomerId -AzContext $context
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

function Get-DiagnosticSettingState {
    $response = Invoke-AzRestMethod -Path $settingPath -Method GET -DefaultProfile $context -WhatIf:$false -Confirm:$false
    switch ([int]$response.StatusCode) {
        404 { return @{ Status = 'Missing'; Detail = 'The diagnostic setting was not found.' } }
        200 {
            $setting = $response.Content | ConvertFrom-Json
            if (-not $workspace) {
                throw "Workspace '$WorkspaceName' was not found in '$ResourceGroupName'. Diagnostic setting '$DiagnosticSettingName' already exists. Verify the workspace and review the existing diagnostic setting in Entra."
            }
            $workspaceId = $setting.properties.workspaceId
            if (-not $workspaceId) {
                return @{ Status = 'Incomplete'; Detail = "Diagnostic setting '$DiagnosticSettingName' returned no workspace destination. Review it in Entra before proceeding." }
            }
            if ($workspaceId -ne $workspace.ResourceId) {
                throw "Diagnostic setting '$DiagnosticSettingName' points to a different workspace. Review it in Entra before proceeding."
            }
            $enabledCategories = @($setting.properties.logs | Where-Object enabled | ForEach-Object { $_.category })
            $missingCategories = @($categories | Where-Object { $_ -notin $enabledCategories })
            if ($missingCategories.Count) {
                return @{
                    Status = 'Incomplete'
                    Detail = "Enable the missing categories ($($missingCategories -join ', ')) on existing Entra diagnostic setting '$DiagnosticSettingName', then rerun Preflight after ingestion."
                }
            }
            return @{ Status = 'Verified' }
        }
        default { throw "Unable to read the Entra diagnostic setting (HTTP $($response.StatusCode)). $($response.Content)" }
    }
}

$settingPath = "/providers/Microsoft.AADIAM/diagnosticSettings/${DiagnosticSettingName}?api-version=2017-04-01"
$existing = Get-DiagnosticSettingState
if ($existing.Status -eq 'Verified') {
    Write-Host "Diagnostic setting '$DiagnosticSettingName' already sends the requested categories to '$WorkspaceName'."
    return
}
if ($existing.Status -ne 'Missing') {
    throw $existing.Detail
}
if (-not $workspace -and -not $Location) {
    throw "Workspace '$WorkspaceName' does not exist. Supply -Location to create it in the existing resource group."
}

$registerInstructions = 'Run Register-AzResourceProvider -ProviderNamespace Microsoft.Insights in the same Azure PowerShell context. Retry Apply when registration is Registered.'
$workspaceStatus = if ($workspace) { 'reused' } else { 'not created' }
$settingWriteAttempted = $false
$settingVerified = $false
try {
    if (-not $WhatIfPreference) {
        try {
            $provider = Get-AzResourceProvider -ProviderNamespace 'Microsoft.Insights' -DefaultProfile $context
        }
        catch {
            throw "Could not check Microsoft.Insights registration in subscription '$SubscriptionId'. Verify permission to read the resource provider or retry after the Azure error. $($_.Exception.Message)"
        }
        if (-not $provider.RegistrationState) {
            throw "Could not determine Microsoft.Insights registration in subscription '$SubscriptionId'. Verify permission to read the resource provider and retry Apply."
        }
        if ($provider.RegistrationState -ne 'Registered') {
            throw "Microsoft.Insights registration in subscription '$SubscriptionId' is '$($provider.RegistrationState)'. $registerInstructions"
        }
    }

    if (-not $workspace) {
        if ($PSCmdlet.ShouldProcess("$ResourceGroupName/$WorkspaceName in subscription $SubscriptionId", 'Create Log Analytics workspace')) {
            $workspaceStatus = 'creation attempted but not confirmed'
            $workspaceParameters = @{
                ResourceGroupName = $ResourceGroupName
                Name = $WorkspaceName
                Location = $Location
                Sku = 'PerGB2018'
                DefaultProfile = $context
            }
            $workspace = New-AzOperationalInsightsWorkspace @workspaceParameters
            if (-not $workspace.ResourceId) {
                throw 'Azure did not return the new workspace resource ID. Verify the workspace before retrying.'
            }
            $workspaceStatus = 'created'
        }
        elseif (-not $WhatIfPreference) {
            Write-Host 'Workspace creation was declined. Apply stopped before making any changes.'
            return
        }
    }

    if (-not $PSCmdlet.ShouldProcess("tenant $TenantId, diagnostic setting '$DiagnosticSettingName', workspace '$WorkspaceName'", 'Enable Entra log export to Log Analytics')) {
        if ($workspaceStatus -eq 'created') {
            Write-Host "Workspace '$WorkspaceName' created. The diagnostic setting write was declined. Rerun Apply to continue setup."
        }
        elseif (-not $WhatIfPreference) {
            Write-Host "The diagnostic setting write was declined. Existing workspace '$WorkspaceName' was left as-is."
        }
        return
    }

    # Check again after any workspace creation and confirmation prompts.
    $current = Get-DiagnosticSettingState
    if ($current.Status -eq 'Verified') {
        Write-Host "Diagnostic setting '$DiagnosticSettingName' already sends the requested categories to '$WorkspaceName'."
        return
    }
    if ($current.Status -ne 'Missing') {
        throw $current.Detail
    }

    $payload = @{
        properties = @{
            workspaceId = $workspace.ResourceId
            logs = @($categories | ForEach-Object { @{ category = $_; enabled = $true } })
        }
    } | ConvertTo-Json -Depth 5 -Compress

    $settingWriteAttempted = $true
    $response = Invoke-AzRestMethod -Path $settingPath -Method PUT -Payload $payload -DefaultProfile $context -WhatIf:$false -Confirm:$false
    if ([int]$response.StatusCode -eq 409 -and $response.Content -match 'not registered to use\s+microsoft\.insights') {
        throw "Subscription '$SubscriptionId' must register Microsoft.Insights. $registerInstructions"
    }
    if ([int]$response.StatusCode -notin @(200, 201)) {
        throw "Entra diagnostic setting creation failed (HTTP $($response.StatusCode)). $($response.Content)"
    }

    # A successful PUT can become visible to GET after a short delay.
    foreach ($delaySeconds in 0, 5, 10, 20) {
        if ($delaySeconds -gt 0) {
            Start-Sleep -Seconds $delaySeconds
        }
        $readback = Get-DiagnosticSettingState
        if ($readback.Status -eq 'Verified') {
            $settingVerified = $true
            break
        }
    }
    if (-not $settingVerified) {
        throw "Diagnostic setting could not be verified after four reads. $($readback.Detail) Review the setting or retry Apply."
    }
}
catch {
    throw "$($_.Exception.Message) Workspace '$WorkspaceName': $workspaceStatus. Diagnostic setting write attempted: $settingWriteAttempted. Readback verified: $settingVerified."
}

Write-Host "Configured and verified '$DiagnosticSettingName' to send tenant logs to '$WorkspaceName'. Workspace: $workspaceStatus."
Write-Host 'Generate a fresh sign-in and run again with -Mode Preflight after the logs arrive.'
