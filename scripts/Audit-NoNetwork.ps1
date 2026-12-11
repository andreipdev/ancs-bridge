<#
Build gate (the processes are not sandboxed, so "no network" is enforced by
review instead of by Windows). Fails if
  * ancsbridged.exe or ancsbridge.exe imports (or delay-loads) a networking DLL, or
  * any C++ source in the repository references a networking API (WinRT Windows.Networking / Windows.Web,
    Winsock, WinHTTP, WinINet, URL monikers, HttpClient).
WinRT classes are activated by name at run time and never show up as DLL imports, which is why the
source scan exists.
  .\scripts\Audit-NoNetwork.ps1 [-BinDir <folder with the two exes>]
#>
param([string]$BinDir)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (-not $BinDir) { $BinDir = Join-Path $root 'build\bin' }
$failures = New-Object System.Collections.Generic.List[string]

$vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
$vsDir = if (Test-Path $vswhere) { & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath }
$dumpbin = if ($vsDir) { Get-ChildItem (Join-Path $vsDir "VC\Tools\MSVC") -Recurse -Filter dumpbin.exe -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -like "*Hostx64\x64*" } | Sort-Object FullName -Descending | Select-Object -First 1 }
if (-not $dumpbin) { throw "dumpbin.exe not found (Visual Studio 2022 with the C++ x64 tools is required)." }

$netDlls = 'ws2_32', 'wsock32', 'mswsock', 'winhttp', 'wininet', 'urlmon', 'webio', 'dnsapi', 'iphlpapi', 'netapi32', 'websocket', 'httpapi'
foreach ($exe in 'ancsbridged.exe', 'ancsbridge.exe') {
    $path = Join-Path $BinDir $exe
    if (-not (Test-Path $path)) { $failures.Add("missing $path"); continue }
    $imports = & $dumpbin.FullName /nologo /imports $path 2>&1 | Out-String
    if ($imports -notmatch 'Section contains the following (delay load )?imports') { $failures.Add("$exe : dumpbin produced no import list"); continue }
    $dlls = [regex]::Matches($imports, '(?im)^\s+([A-Za-z0-9_.\-]+\.dll)\s*$') | ForEach-Object { $_.Groups[1].Value.ToLowerInvariant() } | Sort-Object -Unique
    foreach ($d in $dlls) { foreach ($n in $netDlls) { if ($d -like "*$n*") { $failures.Add("$exe imports $d") } } }
    "{0}: {1} imported DLLs, none networking-related unless listed below" -f $exe, @($dlls).Count
}

$patterns = @(
    'Windows\.Networking', 'Windows::Networking', 'Windows\.Web\b', 'Windows::Web\b',
    'winsock', 'WSAStartup', '\bsocket\s*\(', 'ws2_32', 'winhttp', 'wininet', 'URLDownloadTo',
    'HttpClient', 'InternetOpen', 'WinHttpOpen', 'getaddrinfo', 'IcmpSendEcho')
$sources = Get-ChildItem $root -Recurse -Include *.h, *.cpp | Where-Object { $_.FullName -notlike "$root\build\*" }
foreach ($f in $sources) {
    $n = 0
    foreach ($line in [IO.File]::ReadAllLines($f.FullName)) {
        $n++
        $code = ($line -split '//', 2)[0]   # comments may name what is forbidden
        foreach ($p in $patterns) { if ($code -match $p) { $failures.Add("{0}:{1} matches '{2}'" -f $f.FullName.Substring($root.Length + 1), $n, $p) } }
    }
}
"sources scanned: $(@($sources).Count)"

if ($failures.Count) { 'AUDIT FAILED:'; $failures | ForEach-Object { "  $_" }; exit 1 }
'AUDIT OK: no networking imports or networking API references.'
exit 0
