# Cyber-SOC-Lab: First Detection Script
# Detects whoami.exe launched by PowerShell

Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1} |
Where-Object {
    $_.Message -match '(?m)^Image:\s+.*\\whoami\.exe\s*$' -and
    $_.Message -match '(?m)^ParentImage:\s+.*\\powershell\.exe\s*$'
} |
ForEach-Object {
    Write-Host "DETECTION: PowerShell launched whoami.exe"
}
