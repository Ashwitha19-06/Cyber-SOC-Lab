Sysmon Monitoring Results
Objective
Install Sysmon and verify endpoint telemetry collection.

Activities Performed
Installed Sysmon on Windows 10 VM
Verified Sysmon service was running
Generated test events using:
Notepad
Command Prompt
PowerShell
Event Analysis
Event ID 1
Process Creation Event

Examples observed:

msedge.exe
conhost.exe
Parent Process Analysis
Observed:

powershell.exe -> conhost.exe

Outcome
Successfully collected and analyzed Sysmon process creation events.
