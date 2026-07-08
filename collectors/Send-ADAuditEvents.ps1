<#
.SYNOPSIS
    AD Audit Pro event collector — reads Windows Security event logs on a
    domain controller and forwards mapped audit events to the AD Audit Pro
    ingestion API.

.DESCRIPTION
    Run on each domain controller (scheduled task, every 1-5 minutes).
    Requires "Audit account management", "Audit logon events", and
    "Audit directory service changes" to be enabled via Group Policy
    (Advanced Audit Policy Configuration).

    Tracks a bookmark file so each run only forwards new events.

.EXAMPLE
    .\Send-ADAuditEvents.ps1 -ServerUrl "http://adaudit.district.local:3000" -ApiKey "..."
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $ServerUrl,
    [string] $ApiKey = '',
    [string] $BookmarkPath = "$env:ProgramData\ADAuditPro\bookmark.txt",
    [int] $MaxEvents = 2000,
    # How far back to look on the very first run (no bookmark yet). Raise it to
    # backfill history for testing, e.g. -InitialLookbackMinutes 1440 for a day.
    [int] $InitialLookbackMinutes = 15,
    # Print environment diagnostics (elevation, audit policy, event counts) and exit.
    [switch] $Diagnose
)

$ErrorActionPreference = 'Stop'

function Test-Elevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Elevated)) {
    Write-Warning 'Not running elevated. Reading the Security log requires Administrator (or membership in the "Event Log Readers" group). Events will likely appear as "No new events" until this runs elevated.'
}

# Map Windows Security event IDs -> AD Audit Pro categories/actions
$EventMap = @{
    4720 = @{ category = 'change';   action = 'User Created' }
    4722 = @{ category = 'change';   action = 'User Enabled' }
    4725 = @{ category = 'change';   action = 'User Disabled' }
    4726 = @{ category = 'change';   action = 'User Deleted' }
    4738 = @{ category = 'change';   action = 'User Modified' }
    4727 = @{ category = 'change';   action = 'Group Created' }
    4731 = @{ category = 'change';   action = 'Group Created' }
    4734 = @{ category = 'change';   action = 'Group Deleted' }
    4735 = @{ category = 'change';   action = 'Group Modified' }
    4728 = @{ category = 'change';   action = 'Group Member Added' }
    4732 = @{ category = 'change';   action = 'Group Member Added' }
    4756 = @{ category = 'change';   action = 'Group Member Added' }
    4729 = @{ category = 'change';   action = 'Group Member Removed' }
    4733 = @{ category = 'change';   action = 'Group Member Removed' }
    4757 = @{ category = 'change';   action = 'Group Member Removed' }
    4741 = @{ category = 'change';   action = 'Computer Created' }
    4742 = @{ category = 'change';   action = 'Computer Modified' }
    4743 = @{ category = 'change';   action = 'Computer Deleted' }
    4624 = @{ category = 'logon';    action = 'Logon Success' }
    4625 = @{ category = 'logon';    action = 'Logon Failed';        status = 'Failure' }
    4634 = @{ category = 'logon';    action = 'Logoff' }
    4647 = @{ category = 'logon';    action = 'Logoff' }
    4740 = @{ category = 'logon';    action = 'Account Locked Out';  status = 'Failure' }
    4723 = @{ category = 'password'; action = 'Password Changed' }
    4724 = @{ category = 'password'; action = 'Password Reset' }
    4767 = @{ category = 'password'; action = 'Account Unlocked' }
}
$LogonTypes = @{ '2' = 'Interactive'; '3' = 'Network'; '4' = 'Batch'; '5' = 'Service';
                 '7' = 'Unlock'; '8' = 'NetworkCleartext'; '10' = 'RemoteInteractive'; '11' = 'CachedInteractive' }

# A Windows event-log query allows at most ~23 expressions, so a single filter
# with all 26 mapped IDs (+ the time clause) is an INVALID query — it returns
# nothing (and, under SilentlyContinue, silently). Split the IDs into chunks and
# union the results. -ErrorAction Stop surfaces real failures (e.g. access
# denied) while the benign "no events matched this chunk" case is ignored.
function Get-MappedEvents {
    param([datetime] $Since, [int] $Max)
    $all = @()
    $idList = @($EventMap.Keys)
    for ($i = 0; $i -lt $idList.Count; $i += 20) {
        $chunk = $idList[$i..([Math]::Min($i + 19, $idList.Count - 1))]
        try {
            $all += Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = $chunk; StartTime = $Since } `
                -MaxEvents $Max -ErrorAction Stop
        } catch {
            if ($_.Exception.Message -notmatch 'No events were found') {
                throw ("Failed to read the Security log: $($_.Exception.Message)`n" +
                    'Run elevated (Administrator) and confirm audit policy is enabled. ' +
                    'Run this script with -Diagnose to check.')
            }
        }
    }
    $all
}

# --- diagnostics: explain WHY the log looks empty, then exit
if ($Diagnose) {
    Write-Host "Elevated (can read Security log): $(Test-Elevated)"
    try {
        $total = (Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction Stop).Count
        Write-Host "Security log readable: yes (newest event present: $($total -gt 0))"
        $recent = Get-MappedEvents -Since (Get-Date).AddHours(-24) -Max 5000
        Write-Host "Audited events we map, last 24h: $(@($recent).Count)"
    } catch {
        Write-Host "Security log NOT readable: $($_.Exception.Message)"
    }
    Write-Host "`nAudit policy (need Success/Failure on Logon, Account Management, DS Access):"
    & auditpol /get /category:* 2>$null |
        Select-String -Pattern 'Logon|Logoff|User Account|Computer Account|Security Group|Directory Service'
    return
}

# --- bookmark: only forward events newer than the last run
New-Item -ItemType Directory -Path (Split-Path $BookmarkPath) -Force | Out-Null
$since = (Get-Date).AddMinutes(-$InitialLookbackMinutes)
if (Test-Path $BookmarkPath) {
    try { $since = [datetime]::Parse((Get-Content $BookmarkPath -Raw).Trim()) } catch { }
}

$events = Get-MappedEvents -Since $since -Max $MaxEvents

if (-not $events) { Write-Verbose "No new events since $($since.ToString('o'))."; return }

function Get-EventDataMap([System.Diagnostics.Eventing.Reader.EventLogRecord] $e) {
    $map = @{}
    $xml = [xml]$e.ToXml()
    foreach ($d in $xml.Event.EventData.Data) { if ($d.Name) { $map[$d.Name] = [string]$d.'#text' } }
    return $map
}

$payload = foreach ($e in ($events | Sort-Object TimeCreated)) {
    $m = $EventMap[[int]$e.Id]
    $d = Get-EventDataMap $e
    $details = @{}
    if ($d['LogonType'])      { $details.logonType = $LogonTypes[$d['LogonType']]; if (-not $details.logonType) { $details.logonType = $d['LogonType'] } }
    if ($d['IpAddress'] -and $d['IpAddress'] -ne '-') { $details.ip = $d['IpAddress'] }
    if ($d['SubStatus'])      { $details.subStatus = $d['SubStatus'] }
    if ($d['MemberName'])     { $details.member = $d['MemberName'] }
    if ($d['DisplayName'] -and $d['DisplayName'] -ne '-') { $details.displayName = $d['DisplayName'] }

    $target = if ($m.category -eq 'change' -and $d['TargetUserName'] -and $e.Id -in 4727,4728,4729,4731,4732,4733,4734,4735,4756,4757) { $d['TargetUserName'] }
              elseif ($d['TargetUserName']) { $d['TargetUserName'] } else { $null }
    $source = if ($d['WorkstationName'] -and $d['WorkstationName'] -ne '-') { $d['WorkstationName'] }
              elseif ($e.Id -eq 4740 -and $d['TargetDomainName']) { $d['TargetDomainName'] }  # 4740: caller computer
              elseif ($d['IpAddress'] -and $d['IpAddress'] -ne '-') { $d['IpAddress'] } else { $null }

    @{
        ts          = $e.TimeCreated.ToUniversalTime().ToString('o')
        category    = $m.category
        action      = $m.action
        status      = if ($m.status) { $m.status } else { 'Success' }
        actor       = if ($d['SubjectUserName'] -and $d['SubjectUserName'] -ne '-') { $d['SubjectUserName'] } else { $null }
        target      = $target
        target_type = if ($m.category -eq 'change' -and $e.Id -in 4727,4728,4729,4731,4732,4733,4734,4735,4756,4757) { 'Group' }
                      elseif ($e.Id -in 4741,4742,4743) { 'Computer' } else { 'User' }
        source      = $source
        dc          = $env:COMPUTERNAME
        event_id    = [int]$e.Id
        record_id   = [long]$e.RecordId   # server dedupes on (dc, record_id) — retries are safe
        details     = $details
    }
}

$headers = @{ 'Content-Type' = 'application/json' }
if ($ApiKey) { $headers['X-Api-Key'] = $ApiKey }

# Send in batches of 500
$batchSize = 500
$list = @($payload)
for ($i = 0; $i -lt $list.Count; $i += $batchSize) {
    $batch = $list[$i..([Math]::Min($i + $batchSize - 1, $list.Count - 1))]
    $body = @{ events = $batch } | ConvertTo-Json -Depth 6
    Invoke-RestMethod -Uri "$ServerUrl/api/events" -Method Post -Headers $headers -Body $body | Out-Null
}

# Advance the bookmark to the newest event we forwarded
($events | Sort-Object TimeCreated | Select-Object -Last 1).TimeCreated.AddSeconds(1).ToString('o') |
    Set-Content -Path $BookmarkPath
Write-Verbose "Forwarded $($list.Count) events."
