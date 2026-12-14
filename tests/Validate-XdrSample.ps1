#Requires -Version 7.0
<#
.SYNOPSIS
Runs the three Defender XDR hunts in Log Analytics using synthetic tables.
.DESCRIPTION
This checks the repository KQL logic. Live Defender XDR schema, permissions,
data coverage, and custom detection eligibility require separate validation.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [guid] $WorkspaceId,
    [Parameter(Mandatory)] $AzContext
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot

# Use documentation-only IPv4 and IPv6 ranges and reserved example ASNs.
$fixture = @'
// Place each boundary alert after the later sign-in so the earlier one is always outside the window.
let BoundarySignInTime = bin(now(), 1h) - 3h;
let SampleSignIns = datatable(AccountUpn:string, SessionId:string, ReportId:string,
    AgeMinutes:int, IPAddress:string, NativeAsn:int, EntraIdDeviceId:string, IsCompliant:int, ErrorCode:int)
[
    "trusted-v4", "v4", "v4-before", 21, "192.0.2.1", int(null), "trusted", 1, 0,
    "trusted-v4", "v4", "v4-after", 20, "192.0.2.2", int(null), "trusted", 1, 0,
    "Case-Alert", "case-alert", "case-alert-before", 21, "192.0.2.3", int(null), "trusted", 1, 0,
    "case-alert", "case-alert", "case-alert-after", 20, "192.0.2.4", int(null), "trusted", 1, 0,
    "trusted-v6", "v6", "v6-before", 21, "2001:db8:1459::1", int(null), "trusted", 1, 0,
    "trusted-v6", "v6", "v6-after", 20, "2001:db8:1459::2", int(null), "trusted", 1, 0,
    "pivot", "pivot", "pivot-before", 21, "192.0.2.11", int(null), "trusted", 1, 0,
    "pivot", "pivot", "pivot-after", 20, "198.51.100.11", int(null), "trusted", 1, 0,
    "escalated", "escalated", "escalated-before", 21, "198.51.100.13", int(null), "trusted", 1, 0,
    "escalated", "escalated", "escalated-after", 20, "192.0.2.13", int(null), "untrusted", 0, 0,
    "unrelated", "unrelated", "unrelated-before", 21, "198.51.100.16", int(null), "trusted", 1, 0,
    "unrelated", "unrelated", "unrelated-after", 20, "192.0.2.16", int(null), "untrusted", 0, 0,
    "missing-os", "missing-os", "missing-os-before", 21, "192.0.2.17", int(null), "offboarded", 1, 0,
    "missing-os", "missing-os", "missing-os-after", 20, "192.0.2.18", int(null), "offboarded", 1, 0,
    "missing-pivot", "missing-pivot", "missing-pivot-before", 21, "198.51.100.14", int(null), "missing", 1, 0,
    "missing-pivot", "missing-pivot", "missing-pivot-after", 20, "192.0.2.14", int(null), "missing", 1, 0,
    "offboarded-pivot", "offboarded-pivot", "offboarded-before", 21, "198.51.100.15", int(null), "offboarded", 1, 0,
    "offboarded-pivot", "offboarded-pivot", "offboarded-after", 20, "192.0.2.15", int(null), "offboarded", 1, 0,
    "native-starlink", "native", "native-before", 21, "198.51.100.21", 14593, "trusted", 1, 0,
    "native-starlink", "native", "native-after", 20, "198.51.100.22", 14593, "trusted", 1, 0,
    "native-other", "other", "native-other", 20, "192.0.2.50", 64496, "trusted", 1, 0,
    "unknown-network", "unknown", "unknown-before", 21, "192.0.2.12", int(null), "trusted", 1, 0,
    "unknown-network", "unknown", "unknown-after", 20, "unclassified", int(null), "trusted", 1, 0,
    "blocked", "blocked", "blocked-before", 21, "198.51.100.40", int(null), "trusted", 1, 0,
    "blocked", "blocked", "blocked-after", 20, "192.0.2.40", int(null), "trusted", 1, 53003,
    "separate-a", "shared-session", "shared-a", 21, "192.0.2.31", int(null), "trusted", 1, 0,
    "separate-b", "shared-session", "shared-b", 20, "192.0.2.32", int(null), "trusted", 1, 0,
    "impacted", "impacted", "impacted-signin", 20, "192.0.2.60", int(null), "untrusted", 0, 0,
    "temporal", "temporal", "temporal-signin", 150, "192.0.2.61", int(null), "untrusted", 0, 0,
    "unknown-device", "missing", "unknown-device-signin", 20, "192.0.2.62", int(null), "missing", 1, 0,
    "travel", "travel", "travel-signin", 20, "192.0.2.63", int(null), "trusted", 1, 0,
    "replay", "replay", "replay-signin", 20, "192.0.2.64", int(null), "trusted", 1, 0,
    "outside", "outside", "outside-signin", 20, "192.0.2.65", int(null), "trusted", 1, 0,
    "no-device-id", "no-device-id", "no-device-id-before", 21, "192.0.2.66", int(null), "trusted", 1, 0,
    "no-device-id", "no-device-id", "no-device-id-after", 20, "192.0.2.67", int(null), "", 1, 0,
    "alert-window-inside", "inside", "window-inside-before", 181, "192.0.2.68", int(null), "trusted", 1, 0,
    "alert-window-inside", "inside", "window-inside-after", 180, "192.0.2.69", int(null), "trusted", 1, 0,
    "alert-window-on", "on", "window-on-before", 181, "192.0.2.70", int(null), "trusted", 1, 0,
    "alert-window-on", "on", "window-on-after", 180, "192.0.2.71", int(null), "trusted", 1, 0,
    "alert-window-outside", "outside", "window-outside-before", 181, "192.0.2.72", int(null), "trusted", 1, 0,
    "alert-window-outside", "outside", "window-outside-after", 180, "192.0.2.73", int(null), "trusted", 1, 0
]
| extend Timestamp = iff(AccountUpn startswith "alert-window-", BoundarySignInTime - (AgeMinutes * 1m - 3h), ago(AgeMinutes * 1m)),
         IsManaged = iff(ReportId in ("escalated-after", "unrelated-after"), 0, 1), DeviceTrustType = "AzureAd",
         OSPlatform = iff(ReportId == "missing-os-before", "", "Windows11"), Browser = "Edge", Application = "Example application"
| project-away AgeMinutes;
let FixtureSignInsWithAsn = SampleSignIns | project-rename NetworkAutonomousSystemNumber = NativeAsn;
let FixtureSignIns = SampleSignIns | project-away NativeAsn;
let FixtureDevices = datatable(AadDeviceId:string, DeviceId:string)
[
    "trusted", "mde-trusted",
    "untrusted", "mde-untrusted",
    "offboarded", "mde-offboarded"
]
| extend Timestamp = ago(1h), DeviceName = strcat(DeviceId, ".example"),
         OnboardingStatus = iff(AadDeviceId == "offboarded", "Can be onboarded", "Onboarded"), OSPlatform = "Windows11", OSVersion = "1.0",
         ClientVersion = "1.0", JoinType = "Azure AD joined";
let FixtureAlertEvidence = datatable(AlertId:string, AccountUpn:string, DeviceId:string, EvidenceRole:string, AgeMinutes:int)
[
    "alert-impacted", "IMPacted", "mde-untrusted", "Impacted", 19,
    "alert-case-account", "CASE-ALERT", "", "Impacted", 19,
    "alert-case-account", "CaSe-ALERT", "", "Impacted", 19,
    "alert-escalated-device", "escalated", "mde-untrusted", "Impacted", 19,
    "alert-wrong-device", "unrelated", "mde-trusted", "Impacted", 19,
    "alert-old-device", "unrelated", "mde-untrusted", "Impacted", 14400,
    "alert-temporal", "temporal", "", "Impacted", 149,
    "alert-temporal", "temporal", "mde-untrusted", "Related", 149,
    "alert-temporal", "", "mde-untrusted", "Impacted", 149,
    "alert-later-match", "temporal", "", "Related", 271,
    "alert-later-match", "temporal", "mde-untrusted", "Impacted", 269,
    "alert-later-match", "temporal", "mde-untrusted", "Impacted", 269,
    "alert-stale-device", "temporal", "", "Related", 31,
    "alert-stale-device", "temporal", "mde-untrusted", "Impacted", 29,
    "alert-unknown", "unknown-device", "", "Impacted", 19,
    "alert-travel", "travel", "mde-trusted", "Impacted", 19,
    "alert-replay", "replay", "mde-trusted", "Impacted", 19,
    "alert-mapped-travel", "travel", "mde-trusted", "Impacted", 19,
    "alert-high-mapped-travel", "travel", "mde-trusted", "Impacted", 19,
    "alert-critical-mapped-travel", "travel", "mde-trusted", "Impacted", 19,
    "alert-high-mapped-travel-with-title", "travel", "mde-trusted", "Impacted", 19,
    "alert-mapped-replay", "replay", "mde-trusted", "Impacted", 19,
    "alert-travel-mapping-replay-title", "replay", "mde-trusted", "Impacted", 19,
    "alert-replay-mapping-travel-title", "replay", "mde-trusted", "Impacted", 19,
    "alert-outside", "outside", "mde-trusted", "Impacted", 240,
    "alert-blocked", "blocked", "mde-trusted", "Impacted", 19,
    "alert-window-inside", "alert-window-inside", "mde-trusted", "Impacted", 60,
    "alert-window-on", "alert-window-on", "mde-trusted", "Impacted", 60,
    "alert-window-on", "alert-window-on", "mde-trusted", "Impacted", 60,
    "alert-window-outside", "alert-window-outside", "mde-trusted", "Impacted", 60
]
| extend Timestamp = case(AlertId == "alert-window-inside", BoundarySignInTime + 2h - 1s,
                          AlertId == "alert-window-on", BoundarySignInTime + 2h,
                          AlertId == "alert-window-outside", BoundarySignInTime + 2h + 1s,
                          ago(AgeMinutes * 1m))
| project-away AgeMinutes;
let FixtureAlertInfo = datatable(AlertId:string, Title:string, Severity:string)
[
    "alert-impacted", "Example alert", "Medium",
    "alert-temporal", "Example alert", "Medium",
    "alert-later-match", "Example alert", "Medium",
    "alert-stale-device", "Example alert", "Medium",
    "alert-wrong-device", "Example alert", "Medium",
    "alert-old-device", "Example alert", "Medium",
    "alert-unknown", "Example alert", "Medium",
    "alert-travel", "Atypical travel", "Medium",
    "alert-replay", "AiTM example alert", "Medium",
    "alert-mapped-travel", "Renamed alert", "Medium",
    "alert-high-mapped-travel", "Renamed alert", "High",
    "alert-critical-mapped-travel", "Renamed alert", "Critical",
    "alert-high-mapped-travel-with-title", "Atypical travel", "High",
    "alert-mapped-replay", "Renamed alert", "Medium",
    "alert-travel-mapping-replay-title", "Token replay detected", "Medium",
    "alert-replay-mapping-travel-title", "Atypical travel", "Medium",
    "alert-outside", "Example alert", "Medium",
    "alert-blocked", "Example alert", "Medium",
    "alert-window-inside", "Example alert", "Medium",
    "alert-window-on", "Example alert", "Medium",
    "alert-window-outside", "Example alert", "Medium"
]
| extend Timestamp = iff(AlertId == "alert-old-device", ago(10d), ago(19m)), ServiceSource = "Fixture",
         Category = case(AlertId == "alert-travel", "",
                         AlertId in ("alert-mapped-travel", "alert-travel-mapping-replay-title", "alert-high-mapped-travel",
                                     "alert-critical-mapped-travel", "alert-high-mapped-travel-with-title"), "FixtureTravel",
                         AlertId in ("alert-mapped-replay", "alert-replay-mapping-travel-title"), "FixtureReplay",
                         "Example");
let FixtureAlertMetadataMappings = datatable(Category:string, ServiceSource:string, AlertClass:string)
[
    "FixtureTravel", "Fixture", "Travel",
    "FixtureReplay", "Fixture", "Replay",
    "FixtureReplay", "Fixture", "Replay"
];
'@

$benign = 'LIKELY_BENIGN'
$low = 'LOW_SUSPICION'
$high = 'HIGH_SUSPICION'
$investigate = 'INVESTIGATE'
$alertProjection = '| project AlertId, TriageVerdict, Escalate, IncidentId, UnknownPostureInWindow, UntrustedImpactedSignIns, StarlinkSignInsInWindow, IsReplayAlert, AlertClassification, AlertClassificationSource, Evidence'

$checks = @(
    @{
        File = 'starlink-device-posture-hunt.kql'
        Key = 'ReportId'
        SignInTable = 'FixtureSignInsWithAsn'
        Projection = '| project ReportId, TriageVerdict, Escalate, AlertCount, ImpactedAlertCount'
        Expected = [ordered]@{
            'v4-before' = @($benign, $false)
            'v4-after' = @($benign, $false)
            'case-alert-before' = @($investigate, $false, 1)
            'case-alert-after' = @($investigate, $false, 1)
            'v6-before' = @($benign, $false)
            'v6-after' = @($benign, $false)
            'pivot-before' = @($low, $false)
            'escalated-after' = @($high, $true, 1, 1)
            'unrelated-after' = @($high, $false, 1, 0)
            'missing-os-before' = @($investigate, $false)
            'missing-os-after' = @($investigate, $false)
            'missing-pivot-after' = @($investigate, $false)
            'offboarded-after' = @($high, $false)
            'native-before' = @($benign, $false)
            'native-after' = @($benign, $false)
            'unknown-before' = @($investigate, $false)
            'shared-a' = @($benign, $false)
            'shared-b' = @($benign, $false)
            'impacted-signin' = @($investigate, $false, 1)
            'temporal-signin' = @($investigate, $false)
            'unknown-device-signin' = @($investigate, $false)
            'travel-signin' = @($investigate, $false)
            'replay-signin' = @($investigate, $false)
            'outside-signin' = @($benign, $false, 0)
            'no-device-id-before' = @($benign, $false, 0)
            'no-device-id-after' = @($investigate, $false, 0)
            'window-inside-before' = @($benign, $false, 0)
            'window-inside-after' = @($investigate, $false, 1, 1)
            'window-on-before' = @($benign, $false, 0)
            'window-on-after' = @($investigate, $false, 1, 1)
            'window-outside-before' = @($benign, $false, 0)
            'window-outside-after' = @($benign, $false, 0, 0)
        }
    }
    @{
        File = 'same-session-ip-hop-xdr.kql'
        Key = 'ReportId'
        SignInTable = 'FixtureSignInsWithAsn'
        Projection = '| project ReportId, TriageVerdict, Escalate, AlertCount, ImpactedAlertCount'
        Expected = [ordered]@{
            'v4-after' = @($benign, $false)
            'case-alert-after' = @($investigate, $false, 1)
            'v6-after' = @($benign, $false)
            'pivot-after' = @($low, $false)
            'escalated-after' = @($high, $true, 1, 1)
            'unrelated-after' = @($high, $false, 1, 0)
            'missing-os-after' = @($investigate, $false)
            'missing-pivot-after' = @($investigate, $false)
            'offboarded-after' = @($high, $false)
            'native-after' = @($benign, $false)
            'unknown-after' = @($investigate, $false)
            'no-device-id-after' = @($investigate, $false, 0)
            'window-inside-after' = @($investigate, $false, 1, 1)
            'window-on-after' = @($investigate, $false, 1, 1)
            'window-outside-after' = @($benign, $false, 0, 0)
        }
    }
    @{
        File = 'starlink-alert-correlation.kql'
        Key = 'AlertId'
        SignInTable = 'FixtureSignIns'
        Projection = $alertProjection
        Expected = [ordered]@{
            'alert-impacted' = @($high, $true, 0, 1, 'Unclassified', 'Unclassified')
            'alert-temporal' = @($high, $false, 0, 0, 'Unclassified', 'Unclassified')
            'alert-later-match' = @($high, $true, 0, 1, 'Unclassified', 'Unclassified')
            'alert-stale-device' = @($high, $false, 0, 0, 'Unclassified', 'Unclassified')
            'alert-wrong-device' = @($high, $false, 0, 0, 'Unclassified', 'Unclassified')
            'alert-old-device' = $null
            'alert-unknown' = @($investigate, $false, 1, 0, 'Unclassified', 'Unclassified')
            'alert-travel' = @($benign, $false, 0, 0, 'Travel', 'Title')
            'alert-replay' = @($investigate, $false, 0, 0, 'Replay', 'Title')
            'alert-mapped-travel' = @($benign, $false, 0, 0, 'Travel', 'StructuredMetadata')
            'alert-high-mapped-travel' = @($investigate, $false, 0, 0, 'Unclassified', 'Unclassified')
            'alert-critical-mapped-travel' = @($investigate, $false, 0, 0, 'Unclassified', 'Unclassified')
            'alert-high-mapped-travel-with-title' = @($benign, $false, 0, 0, 'Travel', 'Title')
            'alert-mapped-replay' = @($investigate, $false, 0, 0, 'Replay', 'StructuredMetadata')
            'alert-travel-mapping-replay-title' = @($investigate, $false, 0, 0, 'Replay', 'Title')
            'alert-replay-mapping-travel-title' = @($investigate, $false, 0, 0, 'Replay', 'StructuredMetadata')
            'alert-window-inside' = @($low, $false, 0, 0, 'Unclassified', 'Unclassified')
            'alert-window-on' = @($low, $false, 0, 0, 'Unclassified', 'Unclassified')
            'alert-window-outside' = $null
        }
    }
    @{
        File = 'starlink-alert-correlation.kql'
        Key = 'AlertId'
        Projection = $alertProjection
        # Bind input tables without rewriting any of the shipped query, including its empty mapping.
        TableBindings = @'
let EntraIdSignInEvents = FixtureSignIns
| where AccountUpn in ("travel", "replay")
| extend NetworkAutonomousSystemNumber = 14593;
let DeviceInfo = FixtureDevices;
let AlertEvidence = FixtureAlertEvidence;
let AlertInfo = FixtureAlertInfo | where AlertId in ("alert-travel", "alert-replay", "alert-mapped-replay");
'@
        Expected = [ordered]@{
            'alert-travel' = @($benign, $false, 0, 0, 'Travel', 'Title')
            'alert-replay' = @($investigate, $false, 0, 0, 'Replay', 'Title')
            'alert-mapped-replay' = @($low, $false, 0, 0, 'Unclassified', 'Unclassified')
        }
    }
)

$failures = 0
foreach ($check in $checks) {
    $queryName = if ($check.TableBindings) { "$($check.File) (shipped)" } else { $check.File }
    try {
        $hunt = Get-Content -Raw -LiteralPath (Join-Path $repoRoot "queries/defender-xdr/$($check.File)")
        if (-not $check.TableBindings) {
            # Swap table names, configure reserved prefixes, and supply fixture-only mappings in memory.
            $hunt = $hunt -creplace '\bEntraIdSignInEvents\b', $check.SignInTable -creplace
                '\bDeviceInfo\b', 'FixtureDevices' -creplace '\bAlertEvidence\b', 'FixtureAlertEvidence' -creplace
                '\bAlertInfo\b', 'FixtureAlertInfo' -creplace
                '(?m)^let starlinkIPv4Ranges = .*?;', 'let starlinkIPv4Ranges = dynamic(["192.0.2.0/24"]);' -creplace
                '(?m)^let starlinkIPv6Ranges = .*?;', 'let starlinkIPv6Ranges = dynamic(["2001:db8:1459::/48"]);' -creplace
                '(?m)^let alertMetadataMappings = datatable\(Category:string, ServiceSource:string, AlertClass:string\) \[\];',
                'let alertMetadataMappings = FixtureAlertMetadataMappings;'
        }
        $query = $fixture, $check.TableBindings, $hunt, $check.Projection -join "`n"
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

    foreach ($name in $check.Expected.Keys) {
        $expected = $check.Expected[$name]
        $caseRows = @($rows | Where-Object -Property $check.Key -EQ $name)
        $expectedRows = [int]($null -ne $expected)
        $passed = $caseRows.Count -eq $expectedRows
        $detail = "Expected $expectedRows row(s), got $($caseRows.Count)."
        if ($passed -and $expectedRows -eq 1) {
            $row = $caseRows[0]
            $passed = $row.TriageVerdict -eq $expected[0] -and ([string]$row.Escalate) -eq ([string]$expected[1])
            $detail = "Verdict=$($row.TriageVerdict), Escalate=$($row.Escalate)"
            if ($check.Key -eq 'AlertId') {
                $passed = $passed -and [string]::IsNullOrEmpty($row.IncidentId) -and
                    ([string]$row.UnknownPostureInWindow) -eq ([string]$expected[2]) -and
                    ([string]$row.UntrustedImpactedSignIns) -eq ([string]$expected[3]) -and $row.StarlinkSignInsInWindow -eq 1 -and
                    $row.AlertClassification -eq $expected[4] -and $row.AlertClassificationSource -eq $expected[5] -and
                    ([string]$row.IsReplayAlert) -eq ([string]($expected[4] -eq 'Replay')) -and
                    $row.Evidence.Contains("Classification=$($expected[4]) ($($expected[5]))")
                $detail += ", Sign-ins=$($row.StarlinkSignInsInWindow), Unknown posture=$($row.UnknownPostureInWindow), Impacted matches=$($row.UntrustedImpactedSignIns), IncidentId=$($row.IncidentId)"
                $detail += ", Classification=$($row.AlertClassification), Classification source=$($row.AlertClassificationSource)"
            } elseif ($expected.Count -gt 2) {
                $passed = $passed -and ([string]$row.AlertCount) -eq ([string]$expected[2])
                $detail += ", Alerts=$($row.AlertCount)"
                if ($expected.Count -gt 3) {
                    $passed = $passed -and ([string]$row.ImpactedAlertCount) -eq ([string]$expected[3])
                    $detail += ", Impacted alerts=$($row.ImpactedAlertCount)"
                }
            }
        }
        if (-not $passed) { $failures++ }
        [pscustomobject]@{ Query = $queryName; Case = $name; Status = ('FAIL', 'PASS')[[int]$passed]; Detail = $detail }
    }

    $unexpected = @($rows | Where-Object { $_.($check.Key) -notin $check.Expected.Keys })
    if ($unexpected.Count) {
        $failures++
        [pscustomobject]@{
            Query = $queryName; Case = 'Unexpected results'; Status = 'FAIL'
            Detail = $unexpected.($check.Key) -join ', '
        }
    }
}

if ($failures) {
    throw "$failures XDR synthetic checks failed. Review the results above."
}
