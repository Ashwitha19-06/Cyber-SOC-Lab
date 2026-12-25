# Cyber-SOC-Lab: Continuous Sysmon Monitor

$logName = "Microsoft-Windows-Sysmon/Operational"
$checkpointPath = Join-Path $env:USERPROFILE "Desktop\sysmon_checkpoint.txt"

# Load the previous checkpoint if available

[long]$savedRecordId = 0

if (
    (Test-Path $checkpointPath) -and
    [long]::TryParse(
        (Get-Content $checkpointPath -Raw).Trim(),
        [ref]$savedRecordId
    ) -and
    $savedRecordId -ge 0
) {
    $lastRecordId = $savedRecordId
    Write-Host "Previous checkpoint loaded"
}
else {
    $lastRecordId = (Get-WinEvent -LogName $logName -MaxEvents 1).RecordId
    Write-Host "Starting with latest Sysmon event"
}
# Detect a possible Sysmon log reset
$latestEvent = Get-WinEvent -LogName $logName -MaxEvents 1

if ($latestEvent.RecordId -lt $lastRecordId) {
    Write-Warning "Possible Sysmon log reset detected"
    $lastRecordId = 0
}
Write-Host "SOC Monitor initialized"
Write-Host "Starting Record ID: $lastRecordId"
# Continuous Sysmon Monitoring

Write-Host "SOC Monitoring started"
Write-Host "Press Ctrl+C to stop"

while ($true) {

    Start-Sleep -Seconds 5

  $filterXml = @"
<QueryList>
  <Query Id="0" Path="$logName">
    <Select Path="$logName">*[System[EventRecordID &gt; $lastRecordId]]</Select>
  </Query>
</QueryList>
"@

try {
    $events = @(Get-WinEvent -FilterXml $filterXml -ErrorAction Stop)
}
catch {
    if ($_.FullyQualifiedErrorId -like "NoMatchingEventsFound*") {
        $events = @()
    }
    else {
        Write-Warning "Sysmon query failed: $($_.Exception.Message)"
        continue
    }
}

    $newEvents = @(
        $events | Where-Object {
            $_.RecordId -gt $lastRecordId
        }
    )

    if ($newEvents.Count -gt 0) {

        Write-Host "New events detected: $($newEvents.Count)"
         $newEvents |
    Select-Object RecordId, TimeCreated, Id |
    Format-Table -AutoSize |
    Out-Host
# Display process names from new process creation events
foreach ($event in $newEvents) {
    if ($event.Id -eq 1) {
        if ($event.Message -match '(?m)^Image:\s*(.+)$') {
            Write-Host "Process Created: $($Matches[1].Trim())"
         # Extract Process ID from Sysmon Event ID 1
$processId = "Unknown"

if ($event.Message -match '(?m)^ProcessId:\s*(\d+)\s*$') {
    $processId = $Matches[1]
}   
# Detect PowerShell launching whoami.exe
if (
    $event.Message -match '(?m)^Image:\s*.*\\whoami\.exe\s*$' -and
    $event.Message -match '(?m)^ParentImage:\s*.*\\powershell\.exe\s*$'
) {
  Write-Host "LAB ALERT: PowerShell launched whoami.exe | PID: $processId | Time: $($event.TimeCreated) | Record ID: $($event.RecordId)" -ForegroundColor Yellow

}
# Detect Command Prompt launching whoami.exe
if (
    $event.Message -match '(?m)^Image:\s*.*\\whoami\.exe\s*$' -and
    $event.Message -match '(?m)^ParentImage:\s*.*\\cmd\.exe\s*$'
) {
   Write-Host "LAB ALERT: CMD launched whoami.exe | PID: $processId | Time: $($event.TimeCreated) | Record ID: $($event.RecordId)" -ForegroundColor Cyan
}
# Detect PowerShell launching ipconfig.exe
if (
    $event.Message -match '(?m)^Image:\s*.*\\ipconfig\.exe\s*$' -and
    $event.Message -match '(?m)^ParentImage:\s*.*\\powershell\.exe\s*$'
) {
  Write-Host "LAB ALERT: PowerShell launched ipconfig.exe | PID: $processId | Time: $($event.TimeCreated) | Record ID: $($event.RecordId)" -ForegroundColor Green

}
        }
    }
}
        $lastRecordId = (
            $newEvents |
            Measure-Object -Property RecordId -Maximum
        ).Maximum
# Save the latest processed Record ID
Set-Content -Path $checkpointPath -Value $lastRecordId
    }
}
