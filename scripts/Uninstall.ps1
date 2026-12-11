<#
Removes ancs-bridge: stops it, unregisters the task (and the Run-key fallback),
removes the optional firewall rules, deletes dist\.
  .\scripts\Uninstall.ps1 [-PurgeData]
-PurgeData also deletes the data folder (queue, key, config, logs).
Phone Link is not touched; to get it back, undo the Phone Link steps in README.md.
#>
param([switch]$PurgeData)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root 'dist'
$taskName = 'AncsBridge'
if (Test-Path (Join-Path $dist 'ancsbridge.exe')) { & (Join-Path $PSScriptRoot 'Stop.ps1') }
if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName $taskName -Confirm:$false; "task '$taskName' removed" }
if (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name $taskName -ErrorAction SilentlyContinue) {
    Remove-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name $taskName; 'Run entry removed'
}
$rules = Get-NetFirewallRule -DisplayName 'AncsBridge *' -ErrorAction SilentlyContinue
if ($rules) {
    try { $rules | Remove-NetFirewallRule -ErrorAction Stop; 'firewall rules removed' }
    catch { 'firewall rules exist but removing them needs admin: run  Remove-NetFirewallRule -DisplayName "AncsBridge *"  in an elevated PowerShell' }
}
if (Test-Path $dist) { Remove-Item -Recurse -Force $dist; "deleted $dist" }
if ($PurgeData) {
    $data = Join-Path $root 'data'
    if (Test-Path $data) { Remove-Item -Recurse -Force $data; "deleted $data" }
}
'uninstalled'
