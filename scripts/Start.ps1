<#
Enables and starts the ancs-bridge task (after Stop.ps1).
  .\scripts\Start.ps1
#>
$ErrorActionPreference = 'Stop'
$taskName = 'AncsBridge'
$dist = Join-Path (Split-Path -Parent $PSScriptRoot) 'dist'
Enable-ScheduledTask -TaskName $taskName | Out-Null
Start-ScheduledTask -TaskName $taskName
$deadline = (Get-Date).AddSeconds(15)
do { Start-Sleep -Milliseconds 500; $st = & (Join-Path $dist 'ancsbridge.exe') status 2>$null } while ($LASTEXITCODE -eq 3 -and (Get-Date) -lt $deadline)
"status: $st"
