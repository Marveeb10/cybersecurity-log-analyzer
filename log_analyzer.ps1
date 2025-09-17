<#
.SYNOPSIS
  Cybersecurity Log Analyzer - Detects suspicious login activity from Windows Security Logs.

.DESCRIPTION
  Scans Windows Security Event Log for failed logon attempts (Event ID 4625) 
  and account lockouts (Event ID 4740).
  Builds a name→value map from the event XML EventData so field extraction is 
  robust across systems.
  Produces a CSV report and prints a concise console summary.

.PARAMETER SampleMode
  If specified, read events from 'sample_events.csv' instead of the Windows Event Log (useful for demos).

.OUTPUTS
  - log_analysis_report.csv : Contains parsed/flagged events for review
#>

param(
    [switch]$SampleMode
)

$OutputFile = "log_analysis_report.csv"

function Parse-EventXmlToHashtable {
    param([System.Diagnostics.Eventing.Reader.EventRecord]$EventRecord)

    try {
        [xml]$xml = $EventRecord.ToXml()
        $dataHash = @{}
        foreach ($d in $xml.Event.EventData.Data) {
            $name = $d.Name
            $value = $d.'#text'
            if ($null -eq $name) { continue }
            $dataHash[$name] = $value
        }
        return $dataHash
    } catch {
        return @{}
    }
}

function Extract-FailedLogonFields {
    param([System.Diagnostics.Eventing.Reader.EventRecord]$ev)

    $time = $ev.TimeCreated
    $account = "N/A"
    $ip = "N/A"
    $workstation = "N/A"
    $status = "N/A"
    $message = $ev.FormatDescription()

    $fields = Parse-EventXmlToHashtable -EventRecord $ev

    $possibleAccountKeys = @('TargetUserName','AccountName','SubjectUserName','TargetUser')
    foreach ($k in $possibleAccountKeys) {
        if ($fields.ContainsKey($k) -and ($fields[$k])) {
            $account = $fields[$k]
            break
        }
    }

    $possibleIpKeys = @('IpAddress','SourceAddress','Ip','SourceIpAddress')
    foreach ($k in $possibleIpKeys) {
        if ($fields.ContainsKey($k) -and ($fields[$k])) {
            $ip = $fields[$k]
            break
        }
    }

    if ($fields.ContainsKey('WorkstationName')) { $workstation = $fields['WorkstationName'] }
    if ($fields.ContainsKey('Status') -and $fields['Status']) { $status = $fields['Status'] }

    if ($ip -ne "N/A") {
        $ipv4Pattern = '^\d{1,3}(\.\d{1,3}){3}$'
        $ipv6Pattern = '^[0-9a-fA-F:]{2,}$'
        if (($ip -notmatch $ipv4Pattern) -and ($ip -notmatch $ipv6Pattern)) {
            $ip = "N/A"
        }
    }

    return [PSCustomObject]@{
        TimeCreated = $time
        EventId     = $ev.Id
        Account     = $account
        IP          = $ip
        Workstation = $workstation
        Status      = $status
        Message     = $message
    }
}

# === Load events ===
$failedLogons = @()
$accountLockouts = @()

if ($SampleMode) {
    if (Test-Path -Path "sample_events.csv") {
        $sample = Import-Csv -Path "sample_events.csv"
        $failedLogons = $sample | Where-Object { $_.EventId -eq '4625' }
        $accountLockouts = $sample | Where-Object { $_.EventId -eq '4740' }
    } else {
        Write-Host "Sample mode selected but sample_events.csv not found."
        exit 1
    }
} else {
    try {
        $ev4625 = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 2000 -ErrorAction Stop
        foreach ($e in $ev4625) {
            $failedLogons += (Extract-FailedLogonFields -ev $e)
        }
    } catch {
        Write-Warning "No failed login events found or unable to read 4625 events: $_"
    }

    try {
        $ev4740 = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4740} -MaxEvents 500 -ErrorAction Stop
        foreach ($e in $ev4740) {
            $fields = Parse-EventXmlToHashtable -EventRecord $e
            $acct = $fields['TargetUserName'] -or $fields['AccountName'] -or "N/A"
            $accountLockouts += [PSCustomObject]@{
                TimeCreated = $e.TimeCreated
                Account     = $acct
                EventId     = 4740
            }
        }
    } catch {
        Write-Warning "No account lockout events found =or unable to read 4740 events: $_"
    }
}

# === Export results ===
if ($failedLogons.Count -eq 0 -and $accountLockouts.Count -eq 0) {
    Write-Host "No relevant events found. Exiting."
    exit 0
}

$export = $failedLogons
$export | Export-Csv -Path $OutputFile -NoTypeInformation -Force

# === Print summary ===
Write-Host "===== Cybersecurity Log Analyzer ====="
Write-Host ("Failed Logins: {0}" -f $failedLogons.Count)
Write-Host ("Account Lockouts: {0}" -f $accountLockouts.Count)
Write-Host ""

Write-Host "Top 5 Offender IPs:"
$failedLogons | Where-Object { $_.IP -ne "N/A" } |
    Group-Object IP | Sort-Object Count -Descending |
    Select-Object Name, Count -First 5 | Format-Table -AutoSize

Write-Host ""
Write-Host "Top 5 Targeted Accounts:"
$failedLogons |
    Group-Object Account | Sort-Object Count -Descending |
    Select-Object Name, Count -First 5 | Format-Table -AutoSize

Write-Host ""
Write-Host "Report saved to $OutputFile"

