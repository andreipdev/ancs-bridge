<#
Optional: Windows Firewall rules that block all inbound and outbound network traffic
for ancsbridged.exe and ancsbridge.exe, so "no network" is enforced by Windows as well as by the build
audit. Needs one administrator prompt; re-launches itself elevated if necessary.
Removed by Uninstall.ps1 (or: Remove-NetFirewallRule -DisplayName "AncsBridge *" as admin).
#>
$ErrorActionPreference = 'Stop'
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Start-Process powershell.exe -Verb RunAs -Wait -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`""
    Get-NetFirewallRule -DisplayName 'AncsBridge *' -ErrorAction SilentlyContinue | Select-Object DisplayName, Direction, Action, Enabled | Format-Table -AutoSize
    return
}
$dist = Join-Path (Split-Path -Parent $PSScriptRoot) 'dist'
foreach ($exe in 'ancsbridged.exe', 'ancsbridge.exe') {
    $path = Join-Path $dist $exe
    foreach ($dir in 'Outbound', 'Inbound') {
        $name = "AncsBridge block $exe $dir"
        Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        New-NetFirewallRule -DisplayName $name -Direction $dir -Program $path -Action Block -Profile Any | Out-Null
        "added: $name"
    }
}
