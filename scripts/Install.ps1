<#
Installs ancs-bridge for the current user (no admin rights):
  1. stops a running service (graceful), 2. copies build\bin\*.exe to dist\,
  3. registers the per-user Task Scheduler task "AncsBridge" (at logon + 15-minute watchdog that
     does nothing while the service runs), 4. starts it.
The service is started only through Task Scheduler so it runs as an ordinary desktop process of this
user (not as a child of whatever shell ran this script).
  .\scripts\Install.ps1 [-NoStart] [-Startup Task|RunKey]
Run build.cmd first. Uninstall with Uninstall.ps1.
#>
param([switch]$NoStart, [ValidateSet('Task', 'RunKey')][string]$Startup = 'Task')
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$bin = Join-Path $root 'build\bin'
$dist = Join-Path $root 'dist'
$taskName = 'AncsBridge'
$svcExe = Join-Path $dist 'ancsbridged.exe'

foreach ($f in 'ancsbridged.exe', 'ancsbridge.exe') { if (-not (Test-Path (Join-Path $bin $f))) { throw "missing $bin\$f - run build.cmd first" } }

# 1. stop a running instance gracefully
if (Get-Process ancsbridged -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $svcExe }) {
    & (Join-Path $dist 'ancsbridge.exe') service-stop | Out-Null
    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $deadline -and (Get-Process ancsbridged -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $svcExe })) { Start-Sleep -Milliseconds 250 }
    Get-Process ancsbridged -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $svcExe } | Stop-Process -Force
}

# 2. copy binaries (a rebuild never fights a running exe)
New-Item -ItemType Directory -Force $dist | Out-Null
Copy-Item (Join-Path $bin 'ancsbridged.exe'), (Join-Path $bin 'ancsbridge.exe') $dist -Force
"copied binaries to $dist"

# 3. startup registration
$user = "$env:USERDOMAIN\$env:USERNAME"
if ($Startup -eq 'Task') {
    $action = New-ScheduledTaskAction -Execute $svcExe -WorkingDirectory $dist
    $logon = New-ScheduledTaskTrigger -AtLogOn -User $user
    $watch = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 15)
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) `
        -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
    $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $logon, $watch -Settings $settings -Principal $principal `
        -Description 'ancs-bridge (local ANCS client). Remove with scripts\Uninstall.ps1.' -Force | Out-Null
    Enable-ScheduledTask -TaskName $taskName | Out-Null
    "registered Task Scheduler task '$taskName' for $user (at logon + 15-minute watchdog)"
    if (-not $NoStart) { Start-ScheduledTask -TaskName $taskName; 'started the task' }
} else {
    Set-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name $taskName -Value "`"$svcExe`""
    "registered HKCU Run entry '$taskName' (run this script from your own PowerShell window so the entry is not virtualized)"
    if (-not $NoStart) { Start-Process explorer.exe $svcExe; 'started the service through Explorer' }
}

if (-not $NoStart) {
    $deadline = (Get-Date).AddSeconds(15)
    do { Start-Sleep -Milliseconds 500; $st = & (Join-Path $dist 'ancsbridge.exe') status 2>$null } while ($LASTEXITCODE -eq 3 -and (Get-Date) -lt $deadline)
    "status: $st"
}
