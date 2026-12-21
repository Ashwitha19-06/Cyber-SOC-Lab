# Cyber-SOC-Lab: Continuous Sysmon Monitor

$logName = "Microsoft-Windows-Sysmon/Operational"

$lastRecordId = (Get-WinEvent -LogName $logName -MaxEvents 1).RecordId

Write-Host "SOC Monitor initialized"
Write-Host "Starting Record ID: $lastRecordId"
# Continuous Sysmon Monitoring

Write-Host "SOC Monitoring started"
Write-Host "Press Ctrl+C to stop"

while ($true) {

    Start-Sleep -Seconds 5

    $events = @(Get-WinEvent -LogName $logName -MaxEvents 200)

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
# Detect PowerShell launching whoami.exe
if (
    $event.Message -match '(?m)^Image:\s*.*\\whoami\.exe\s*$' -and
    $event.Message -match '(?m)^ParentImage:\s*.*\\powershell\.exe\s*$'
) {
   Write-Host "LAB ALERT: PowerShell launched whoami.exe | Time: $($event.TimeCreated) | Record ID: $($event.RecordId)" -ForegroundColor Yellow
}
        }
    }
}
        $lastRecordId = (
            $newEvents |
            Measure-Object -Property RecordId -Maximum
        ).Maximum
    }
}
