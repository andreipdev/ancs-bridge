<#
Stops ancs-bridge and keeps it stopped:
  graceful `ancsbridge service-stop` (unsubscribe, flush, exit), then disables the task so the
  15-minute watchdog does not restart it. Kills the process only if it is still there after 10 s.
Start again with Start.ps1.
#>
$ErrorActionPreference = 'Stop'
$taskName = 'AncsBridge'
$dist = Join-Path (Split-Path -Parent $PSScriptRoot) 'dist'
$svcExe = Join-Path $dist 'ancsbridged.exe'
if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) { Disable-ScheduledTask -TaskName $taskName | Out-Null; 'task disabled' }
& (Join-Path $dist 'ancsbridge.exe') service-stop
$deadline = (Get-Date).AddSeconds(10)
while ((Get-Date) -lt $deadline -and (Get-Process ancsbridged -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $svcExe })) { Start-Sleep -Milliseconds 250 }
$left = Get-Process ancsbridged -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $svcExe }
if ($left) { $left | Stop-Process -Force; 'service did not stop within 10 s; killed' } else { 'service stopped' }
