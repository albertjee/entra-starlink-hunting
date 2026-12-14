#Requires -Version 7.0
<#
.SYNOPSIS
Runs both repository Sentinel hunts and the persistence audit against synthetic Log Analytics tables.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [guid] $WorkspaceId,
    [Parameter(Mandatory)] $AzContext
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot

# The newer sign-in uses the non-interactive table's string JSON representation.
# The addresses are reserved for documentation.
$fixture = @'
// Place boundary sign-ins and risk events on one clock, well within the lookback.
let BoundarySignInTime = bin(now(), 1h) - 3h;
let FixtureSignIns = datatable(Interactive:bool, UserPrincipalName:string,
    CorrelationId:string, SessionId:string, IPAddress:string, AutonomousSystemNumber:string,
    DeviceId:string, Managed:bool, Latitude:real)
[
    true,  "risk-correlated",   "risk-old",     "session-risk", "192.0.2.1",    "14593", "device-a", true,  0.0,
    false, "risk-correlated",   "risk-current", "session-risk", "198.51.100.1", "7922",  "device-b", false, 0.0,
    true,  "risk-uncorrelated", "other-old",    "session-other","192.0.2.2",    "14593", "device-a", true,  0.0,
    false, "risk-uncorrelated", "other-new",    "session-other","198.51.100.2", "7922",  "device-b", false, 0.0,
    true,  "managed-fast-hop",  "fast-old",     "session-fast", "192.0.2.3",    "14593", "device-c", true,  0.0,
    false, "managed-fast-hop",  "fast-new",     "session-fast", "198.51.100.3", "14593", "device-c", true,  40.0,
    true,  "managed-asn-pivot", "pivot-old",    "session-pivot","192.0.2.4",    "14593", "device-d", true,  0.0,
    false, "managed-asn-pivot", "pivot-new",    "session-pivot","198.51.100.4", "7922",  "device-d", true,  0.0,
    true,  "missing-device",    "device-old",   "session-dev",  "192.0.2.5",    "14593", "device-e", true,  0.0,
    false, "missing-device",    "device-new",   "session-dev",  "198.51.100.5", "14593", "",         true,  0.0,
    true,  "same-ip",           "same-old",     "session-same", "192.0.2.6",    "14593", "device-f", true,  0.0,
    false, "same-ip",           "same-new",     "session-same", "192.0.2.6",    "14593", "device-f", true,  0.0,
    true,  "earlier-replay",    "replay-old",   "session-replay", "192.0.2.7",  "14593", "device-g", true,  0.0,
    false, "earlier-replay",    "replay-new",   "session-replay", "198.51.100.7","14593", "device-g", true,  0.0,
    true,  "travel-risk",       "travel-old",   "session-travel", "192.0.2.8",  "14593", "device-h", true,  0.0,
    false, "travel-risk",       "travel-new",   "session-travel", "198.51.100.8","14593", "device-h", true,  0.0,
    true,  "shared-correlation","shared-id",    "session-shared", "192.0.2.9",  "14593", "device-i", true,  0.0,
    false, "shared-correlation","shared-id",    "session-shared", "198.51.100.9","7922", "device-j", false, 0.0,
    true,  "blocked-attempt",   "blocked-old",  "session-blocked","192.0.2.10", "14593", "device-k", true,  0.0,
    false, "blocked-attempt",   "blocked-new",  "session-blocked","198.51.100.10","7922","device-l", false, 0.0,
    true,  "missing-correlation", "",         "session-missing","192.0.2.11", "14593", "device-m", true,  0.0,
    false, "missing-correlation", "",         "session-missing","198.51.100.11","14593","device-m", true,  0.0,
    true,  "unlinked-nearby", "near-old", "near", "192.0.2.12", "14593", "device-n", true, 0.0,
    false, "unlinked-nearby", "near-new", "near", "198.51.100.12", "14593", "device-n", true, 0.0,
    true,  "unlinked-stale", "stale-old", "stale", "192.0.2.13", "14593", "device-o", true, 0.0,
    false, "unlinked-stale", "stale-new", "stale", "198.51.100.13", "14593", "device-o", true, 0.0,
    true,  "interleaved", "interleaved-first", "primary", "192.0.2.14", "14593", "device-p", true, 0.0,
    false, "interleaved", "interleaved-middle", "other", "192.0.2.14", "14593", "device-p", true, 0.0,
    false, "interleaved", "interleaved-last", "primary", "198.51.100.14", "14593", "device-p", true, 0.0,
    true,  "missing-prior-os", "no-os-first", "no-os", "192.0.2.15", "14593", "device-q", false, 0.0,
    false, "missing-prior-os", "no-os-last", "no-os", "198.51.100.15", "14593", "device-q", false, 0.0,
    true,  "missing-prior-device", "no-device-first", "no-device", "192.0.2.16", "14593", "", false, 0.0,
    false, "missing-prior-device", "no-device-last", "no-device", "198.51.100.16", "14593", "device-r", false, 0.0,
    true,  "duplicate-sign-in", "dupe-old", "dupe", "192.0.2.17", "14593", "device-s", true, 0.0,
    false, "duplicate-sign-in", "dupe-new", "dupe", "198.51.100.17", "14593", "device-s", true, 0.0,
    false, "duplicate-sign-in", "dupe-new", "dupe", "198.51.100.17", "14593", "device-s", true, 0.0,
    true,  "risk-window-inside", "risk-inside-old", "inside", "192.0.2.18", "14593", "device-t", true, 0.0,
    false, "risk-window-inside", "risk-inside-new", "inside", "198.51.100.18", "14593", "device-t", true, 0.0,
    true,  "risk-window-on", "risk-on-old", "on", "192.0.2.19", "14593", "device-u", true, 0.0,
    false, "risk-window-on", "risk-on-new", "on", "198.51.100.19", "14593", "device-u", true, 0.0,
    true,  "risk-window-outside", "risk-outside-old", "outside", "192.0.2.20", "14593", "device-v", true, 0.0,
    false, "risk-window-outside", "risk-outside-new", "outside", "198.51.100.20", "14593", "device-v", true, 0.0
]
// Sign-in ingestion is later than the audit activity. Compare actual activity times.
| extend CreatedDateTime = case(UserPrincipalName startswith "risk-window-", iff(Interactive, BoundarySignInTime - 1m, BoundarySignInTime),
         CorrelationId == "interleaved-first", ago(12m),
         CorrelationId == "interleaved-middle" or Interactive, ago(11m), ago(10m)), TimeGenerated = ago(5m),
         AppId = "sample-app", UserAgent = "sample-browser", UserId = strcat("subject-", UserPrincipalName)
| extend ResultType = case(Interactive, "0", UserPrincipalName == "blocked-attempt", "Failure", "Success")
| extend DeviceDetail = bag_pack("deviceId", DeviceId, "isManaged", Managed, "isCompliant", Managed,
                                 "operatingSystem", iff(CorrelationId == "no-os-first", "", "Windows"), "browser", "Edge"),
         LocationDetails = bag_pack("geoCoordinates", bag_pack("latitude", Latitude, "longitude", 0.0))
| project-away DeviceId, Managed, Latitude;
let FixtureInteractive = FixtureSignIns | where Interactive | project-away Interactive;
let FixtureNonInteractive = FixtureSignIns | where not(Interactive)
| extend DeviceDetail = tostring(DeviceDetail), LocationDetails = tostring(LocationDetails)
| project-away Interactive;
let FixtureRiskEvents = datatable(UserPrincipalName:string, CorrelationId:string, RiskEventType:string)
[
    "risk-correlated",   "risk-current",       "anomalousToken",
    "risk-uncorrelated", "different-request",  "anomalousToken",
    "earlier-replay",    "replay-old",         "anomalousToken",
    "travel-risk",       "travel-new",         "mcasImpossibleTravel",
    "shared-correlation", "shared-id",        "anomalousToken",
    "blocked-attempt",   "blocked-new",       "anomalousToken",
    "missing-correlation", "",               "anomalousToken",
    "unlinked-nearby", "",                   "anomalousToken",
    "unlinked-stale", "",                    "anomalousToken",
    "risk-window-inside", "",                "anomalousToken",
    "risk-window-on", "",                    "anomalousToken",
    "risk-window-outside", "",               "anomalousToken"
]
| extend TimeGenerated = case(UserPrincipalName == "risk-window-inside", BoundarySignInTime + 2h - 1s,
                             UserPrincipalName == "risk-window-on", BoundarySignInTime + 2h,
                             UserPrincipalName == "risk-window-outside", BoundarySignInTime + 2h + 1s,
                             UserPrincipalName == "unlinked-stale", ago(4h), ago(9m));
let FixtureAudit = datatable(Id:string, Result:string, ActorName:string, ActorId:string, TargetName:string, TargetId:string)
[
    "admin-target", "success", "admin", "admin-id", "risk-correlated", "subject-risk-correlated",
    "actor-and-target", "success", "risk-correlated", "subject-risk-correlated", "risk-correlated", "subject-risk-correlated",
    "failed-change", "failure", "admin", "admin-id", "risk-correlated", "subject-risk-correlated",
    "different-user", "success", "admin", "admin-id", "risk-correlated", "unrelated-id",
    "blocked-sign-in", "success", "admin", "admin-id", "blocked-attempt", "subject-blocked-attempt",
    "tied-sign-ins", "success", "admin", "admin-id", "tied-sign-ins", "subject-tied-sign-ins"
]
| extend TimeGenerated = ago(8m), ActivityDateTime = ago(9m), OperationName = "Admin registered security info",
         CorrelationId = strcat("audit-", Id),
         InitiatedBy = bag_pack("user", bag_pack("id", ActorId, "userPrincipalName", ActorName)),
         TargetResources = pack_array(bag_pack("type", "User", "id", TargetId, "userPrincipalName", TargetName));
'@

$expected = [ordered]@{
    'risk-correlated'   = @{ Verdict = 'HIGH_SUSPICION'; Escalate = $true;  AlertCount = 1; DeviceChanged = $true }
    'risk-uncorrelated' = @{ Verdict = 'HIGH_SUSPICION'; Escalate = $false; AlertCount = 0 }
    'managed-fast-hop'  = @{ Verdict = 'LIKELY_BENIGN';   Escalate = $false; AlertCount = 0; Velocity = 'Strong' }
    'managed-asn-pivot' = @{ Verdict = 'LOW_SUSPICION';  Escalate = $false; AlertCount = 0 }
    'missing-device'    = @{ Verdict = 'INVESTIGATE';    Escalate = $false; AlertCount = 0 }
    'same-ip'           = @{ Verdict = $null }
    'earlier-replay'    = @{ Verdict = 'INVESTIGATE';    Escalate = $false; AlertCount = 1; Replay = $true }
    'travel-risk'       = @{ Verdict = 'INVESTIGATE';    Escalate = $false; AlertCount = 1; Replay = $false }
    'shared-correlation' = @{ Verdict = 'HIGH_SUSPICION'; Escalate = $true; AlertCount = 1 }
    'blocked-attempt'   = @{ Verdict = $null }
    'missing-correlation' = @{ Verdict = 'INVESTIGATE'; Escalate = $false; AlertCount = 0 }
    'unlinked-nearby' = @{ Verdict = 'INVESTIGATE'; Escalate = $false; AlertCount = 0; Replay = $false; Unlinked = $true }
    'unlinked-stale' = @{ Verdict = 'LIKELY_BENIGN'; Escalate = $false; AlertCount = 0; Replay = $false; Unlinked = $false }
    'interleaved' = @{ Verdict = 'LIKELY_BENIGN'; Escalate = $false; AlertCount = 0; CheckPair = $true }
    'missing-prior-os' = @{ Verdict = 'INVESTIGATE'; Escalate = $false; AlertCount = 0; OSChanged = $false }
    'missing-prior-device' = @{ Verdict = 'INVESTIGATE'; Escalate = $false; AlertCount = 0; DeviceChanged = $false }
    'duplicate-sign-in' = @{ Verdict = 'LIKELY_BENIGN'; Escalate = $false; AlertCount = 0 }
    'risk-window-inside' = @{ Verdict = 'INVESTIGATE'; Escalate = $false; AlertCount = 0; Unlinked = $true }
    'risk-window-on' = @{ Verdict = 'INVESTIGATE'; Escalate = $false; AlertCount = 0; Unlinked = $true }
    'risk-window-outside' = @{ Verdict = 'LIKELY_BENIGN'; Escalate = $false; AlertCount = 0; Unlinked = $false }
}
$queryNames = @('starlink-hop-vs-replay.kql', 'same-session-ip-hop-sentinel.kql')
$failures = 0

foreach ($queryName in $queryNames) {
    try {
        $hunt = Get-Content -Raw -LiteralPath (Join-Path $repoRoot "queries/sentinel/$queryName")
        # Replace table references while keeping the hunt's detection logic intact.
        $hunt = $hunt -creplace '\bSigninLogs\b', 'FixtureInteractive' -creplace
            '\bAADNonInteractiveUserSignInLogs\b', 'FixtureNonInteractive' -creplace
            '\bAADUserRiskEvents\b', 'FixtureRiskEvents'
        $query = $fixture, $hunt, '| project UserPrincipalName, TriageVerdict, Escalate, AlertCount, VelocityFlag, HighRiskReplayIndicator, HasNearbyUnlinkedRisk, HopSeconds, OSChanged, DeviceChanged' -join "`n"
        $result = Invoke-AzOperationalInsightsQuery -WorkspaceId $WorkspaceId -Query $query -DefaultProfile $AzContext
        if ($result.Error) {
            throw "Log Analytics returned an incomplete result. $($result.Error)"
        }
        $rows = @($result.Results)
    }
    catch {
        $failures++
        [pscustomobject]@{ Query = $queryName; Case = 'Execution'; Status = 'FAIL'; Detail = $_.Exception.Message }
        continue
    }

    foreach ($name in $expected.Keys) {
        $case = $expected[$name]
        $matchesForCase = @($rows | Where-Object UserPrincipalName -EQ $name)
        $expectedRows = [int]($null -ne $case.Verdict)
        $passed = $matchesForCase.Count -eq $expectedRows
        $detail = "Expected $expectedRows row(s), got $($matchesForCase.Count)."
        if ($expectedRows -eq 1 -and $matchesForCase.Count -eq 1) {
            $row = $matchesForCase[0]
            $passed = $row.TriageVerdict -eq $case.Verdict -and
                ([string]$row.Escalate) -eq ([string]$case.Escalate) -and
                ([string]$row.AlertCount) -eq ([string]$case.AlertCount) -and
                (-not $case.Velocity -or $row.VelocityFlag -eq $case.Velocity) -and
                (-not $case.ContainsKey('Replay') -or ([string]$row.HighRiskReplayIndicator) -eq ([string]$case.Replay)) -and
                (-not $case.ContainsKey('Unlinked') -or ([string]$row.HasNearbyUnlinkedRisk) -eq ([string]$case.Unlinked)) -and
                (-not $case.ContainsKey('OSChanged') -or ([string]$row.OSChanged) -eq ([string]$case.OSChanged)) -and
                (-not $case.ContainsKey('DeviceChanged') -or ([string]$row.DeviceChanged) -eq ([string]$case.DeviceChanged))
            if ($case.CheckPair) {
                $expectedHopSeconds = if ($queryName -eq 'same-session-ip-hop-sentinel.kql') { 120 } else { 60 }
                $passed = $passed -and $row.HopSeconds -eq $expectedHopSeconds
            }
            $detail = "Verdict=$($row.TriageVerdict), Escalate=$($row.Escalate), RiskEvents=$($row.AlertCount), UnlinkedRisk=$($row.HasNearbyUnlinkedRisk), Velocity=$($row.VelocityFlag)"
        }
        if (-not $passed) { $failures++ }
        [pscustomobject]@{ Query = $queryName; Case = $name; Status = ('FAIL', 'PASS')[[int]$passed]; Detail = $detail }
    }

    $unexpectedCount = @($rows | Where-Object { $_.UserPrincipalName -notin $expected.Keys }).Count
    if ($unexpectedCount) {
        $failures++
        [pscustomobject]@{ Query = $queryName; Case = 'Unexpected results'; Status = 'FAIL'; Detail = "$unexpectedCount unexpected row(s)." }
    }
}

$auditFile = 'post-hop-persistence-audit.kql'
try {
    $audit = Get-Content -Raw -LiteralPath (Join-Path $repoRoot "queries/remediation/$auditFile")
    $audit = $audit -creplace '\bSigninLogs\b', 'FixtureInteractive' -creplace
        '\bAADNonInteractiveUserSignInLogs\b', 'FixtureNonInteractive' -creplace
        '\bAuditLogs\b', 'FixtureAudit' -creplace '\bFixtureInteractive\b', 'FixtureAuditInteractive'
    $auditSignIns = @'
let FixtureAuditInteractive = union
    (FixtureInteractive | extend Id = CorrelationId),
    (FixtureInteractive
    | where CorrelationId == "risk-old"
    | mv-expand Id = dynamic(["b", "a"]) to typeof(string)
    | extend UserPrincipalName = "tied-sign-ins", UserId = "subject-tied-sign-ins", CorrelationId = "tied-request",
             IPAddress = iff(Id == "a", "198.51.100.200", "192.0.2.200"),
             AutonomousSystemNumber = iff(Id == "a", "7922", "14593"));
'@
    $auditProjection = @'
| mv-expand AuditEvidence
| project UserPrincipalName, OperationCount, HopFrom, HopTo, AuditId = tostring(AuditEvidence.Id), Result = tostring(AuditEvidence.Result),
          IsActor = set_has_element(AuditEvidence.Relationships, "Actor"),
          IsTarget = set_has_element(AuditEvidence.Relationships, "Target")
'@
    $query = $fixture, $auditSignIns, $audit, $auditProjection -join "`n"
    $result = Invoke-AzOperationalInsightsQuery -WorkspaceId $WorkspaceId -Query $query -DefaultProfile $AzContext
    if ($result.Error) {
        throw "Log Analytics returned an incomplete result. $($result.Error)"
    }
    $rows = @($result.Results | Where-Object AuditId -NE 'tied-sign-ins')
    $tied = @($result.Results | Where-Object AuditId -EQ 'tied-sign-ins')
    $targetOnly = @($rows | Where-Object AuditId -EQ 'admin-target')
    $bothRoles = @($rows | Where-Object AuditId -EQ 'actor-and-target')
    $passed = $rows.Count -eq 2 -and $targetOnly.Count -eq 1 -and $bothRoles.Count -eq 1 -and
        ([string]$targetOnly[0].IsActor) -eq 'False' -and ([string]$targetOnly[0].IsTarget) -eq 'True' -and
        ([string]$bothRoles[0].IsActor) -eq 'True' -and ([string]$bothRoles[0].IsTarget) -eq 'True' -and
        @($rows | Where-Object {
            $_.UserPrincipalName -ne 'risk-correlated' -or $_.OperationCount -ne 2 -or $_.Result -ne 'success'
        }).Count -eq 0
    if (-not $passed) { $failures++ }
    [pscustomobject]@{
        Query = $auditFile
        Case = 'Successful actor and target evidence'
        Status = ('FAIL', 'PASS')[[int]$passed]
        Detail = "Expected two successful audit events for the affected user. Returned $($rows.Count) row(s)."
    }
    $tiePassed = $tied.Count -eq 1 -and $tied[0].HopFrom -eq '7922' -and $tied[0].HopTo -eq '14593'
    if (-not $tiePassed) { $failures++ }
    [pscustomobject]@{
        Query = $auditFile
        Case = 'Equal activity and ingestion timestamps use sign-in ID order'
        Status = ('FAIL', 'PASS')[[int]$tiePassed]
        Detail = "Expected 7922 -> 14593, returned $($tied.HopFrom) -> $($tied.HopTo)."
    }
}
catch {
    $failures++
    [pscustomobject]@{ Query = $auditFile; Case = 'Execution'; Status = 'FAIL'; Detail = $_.Exception.Message }
}

if ($failures) {
    throw "$failures Sentinel sample checks failed. Review the case details above."
}
