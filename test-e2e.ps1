<#
Offline end-to-end test of ancs-bridge, with the fake iPhone only:
no Bluetooth API is touched. Runs a private service instance ("e2e") on build\e2e\data, so it
never collides with an installed service or the real data folder. Needs PowerShell 7.5+.
  .\test-e2e.ps1        (run build.cmd first)
Exit code 0 = all checks passed.
#>
$ErrorActionPreference = 'Stop'
$repo = $PSScriptRoot
$cli  = Join-Path $repo 'build\bin\ancsbridge.exe'
$svcExe = Join-Path $repo 'build\bin\ancsbridged.exe'
$root = Join-Path $repo 'build\e2e'
$data = Join-Path $root 'data'
$inst = 'e2e'
$script:pass = 0; $script:fail = New-Object System.Collections.Generic.List[string]
function Check([bool]$cond, [string]$name) { if ($cond) { $script:pass++; "  ok   $name" } else { $script:fail.Add($name); "  FAIL $name" } }
function Invoke-BtCli { $o = & $cli --instance $inst @args; $code = $LASTEXITCODE; $j = $null; try { $j = $o | ConvertFrom-Json -DateKind String } catch {}; [pscustomobject]@{ exit = $code; j = $j; raw = "$o" } }
function Start-Svc { $p = Start-Process $svcExe -ArgumentList '--fake-phone', 'demo1', '--instance', $inst, '--data-dir', $data -PassThru; $script:svcPid = $p.Id }
function Wait-Until([scriptblock]$cond, [int]$seconds) { $end = (Get-Date).AddSeconds($seconds); while ((Get-Date) -lt $end) { if (& $cond) { return $true }; Start-Sleep -Milliseconds 250 }; return $false }
function Stop-Svc { $null = Invoke-BtCli service-stop; $ok = Wait-Until { -not (Get-Process -Id $script:svcPid -ErrorAction SilentlyContinue) } 10; $ok }

foreach ($f in $cli, $svcExe) { if (-not (Test-Path $f)) { throw "missing $f - run build.cmd first" } }
$null = & $cli --instance $inst service-stop 2>$null
if (Test-Path $root) { Remove-Item -Recurse -Force $root }
New-Item -ItemType Directory -Force $data | Out-Null

"== 1. first start, configure live mode"
Start-Svc
Check (Wait-Until { (Invoke-BtCli status).j.link.state -eq 'ready' } 15) 'status reaches ready'
$st = (Invoke-BtCli status).j
Check ($st.service.running -and $st.config.mode -eq 'synthetic') 'fresh install starts in synthetic mode'
Check ($st.dismiss.mode -eq 'disabled') 'fresh install starts with dismissal disabled'
Check ((Invoke-BtCli config set --name mode --value live).j.ok) 'config set mode live'
Check ((Invoke-BtCli config set --name all-apps --value on).j.ok) 'config set all-apps on'
$de = Invoke-BtCli config set --name dismiss --value enabled
Check ($de.j.ok -and $de.j.config.dismiss -eq 'enabled' -and -not $de.j.config.iphoneDismissVerified) 'dismiss enabled without a verified gate'
Check ((Stop-Svc)) 'service-stop exits within 10 s'

"== 2. restart: catch-up under live mode"
Start-Svc
Check (Wait-Until { (Invoke-BtCli read --max 50).j.count -ge 5 } 15) 'five demo alerts arrive'
$r = (Invoke-BtCli read --max 50).j
$items = @($r.items)
Check ($r.order -eq 'oldest-first' -and (($items.seq | ForEach-Object { $_ }) -join ',') -eq ((@($items.seq) | Sort-Object) -join ',')) 'items are oldest first'
Check (@($items | Where-Object preExisting).Count -eq 3 -and @($items | Where-Object { -not $_.preExisting }).Count -eq 2) 'three pre-existing, two new'
$bank = $items | Where-Object bundleId -eq 'com.example.bank'
$shop = $items | Where-Object bundleId -eq 'com.example.shop'
$news = $items | Where-Object bundleId -eq 'com.example.news'
$sms  = @($items | Where-Object bundleId -eq 'com.apple.MobileSMS')
Check ($bank.previewHidden -and $bank.preview -eq '' -and ($bank.redactions -contains 'sensitive_content')) 'verification-code alert stored without text'
Check ($shop.preview -like '*[[]link]*' -and $shop.preview -notlike '*shop.example.com*') 'link redacted'
Check ($news.app -eq 'Example News' -and $news.title -eq 'Headline') 'app name and title from the phone'
Check ($sms.Count -eq 2 -and $sms[0].app -eq 'Messages' -and $sms[0].canDismiss) 'Messages alerts are dismissible (nothing protected by default)'
Check (@($items | Where-Object { -not $_.key -or -not $_.handle }).Count -eq 0) 'every item has key and handle'

"== 3. dismissal"
$d = Invoke-BtCli dismiss --handle $shop.handle --reason 'e2e promotional'
Check ($d.exit -eq 0 -and $d.j.iphoneRemoved -eq $true) 'single-step dismiss removes the alert on the (fake) phone'
$after = (Invoke-BtCli read --max 50).j.items | Where-Object key -eq $shop.key
Check ($after.live -eq 'removed' -and $after.removedReason -eq 'dismissed_by_bridge') 'item marked dismissed_by_bridge'
$rp = Invoke-BtCli dismiss --handle $shop.handle
Check ($rp.exit -eq 4 -and $rp.j.error.code -eq 'alert_not_found') 'replayed handle rejected'
$t = $news.handle.ToCharArray(); $t[-2] = if ($t[-2] -eq 'A') { 'B' } else { 'A' }
$tp = Invoke-BtCli dismiss --handle (-join $t)
Check ($tp.exit -eq 4 -and $tp.j.error.code -eq 'handle_invalid') 'tampered handle rejected'
$wc = Invoke-BtCli dismiss --handle $news.handle --confirm 'c2.1.AAAAAAAAAAAAAAAA'
Check ($wc.exit -eq 4 -and $wc.j.error.code -eq 'confirmation_invalid') 'wrong confirm token rejected'
$pd = Invoke-BtCli prepare-dismiss --handle $news.handle
$cd = Invoke-BtCli dismiss --handle $news.handle --confirm $pd.j.confirmToken
Check ($pd.j.ok -and $cd.exit -eq 0 -and $cd.j.iphoneRemoved) 'two-step prepare + confirm dismiss still works'
$audit = Get-Content (Join-Path $data 'audit.log') -ErrorAction SilentlyContinue
Check (@($audit).Count -ge 4 -and ($audit -join "`n") -notmatch 'Weekend|Headline|Markets') 'audit log written, no content'

"== 4. ack, restart, no re-queue"
$all = (Invoke-BtCli read --max 50).j.items
$ackedKeys = @($all.key)
$ak = Invoke-BtCli ack --keys ($ackedKeys -join ',')
Check ($ak.exit -eq 0 -and $ak.j.ok) 'ack all keys'
Check ((Invoke-BtCli read --max 50).j.count -eq 0) 'queue empty after ack'
Check ((Stop-Svc)) 'service-stop exits within 10 s'
Start-Svc
$null = Wait-Until { (Invoke-BtCli status).j.link.state -eq 'ready' } 15
Start-Sleep -Seconds 3
$again = @((Invoke-BtCli read --max 50).j.items)
$requeued = @($again | Where-Object { $ackedKeys -contains $_.key })
Check ($requeued.Count -eq 0) "acked alerts are not re-queued after restart ($($again.Count) new item(s) from the fake phone's fresh session)"

"== 5. stop, then storage hygiene (data at rest)"
Check ((Stop-Svc)) 'final service-stop exits within 10 s'
$ns = Invoke-BtCli status
Check ($ns.exit -eq 3) 'CLI reports the service as not running (exit 3)'
$needles = 'Weekend sale', 'Markets were calm', 'hello from the fake phone', 'second message', '482913', 'Demo Sender', 'shop.example.com'
$hits = foreach ($f in Get-ChildItem $data -File -Recurse) {
    $txt8 = [Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes($f.FullName))
    $txt16 = [Text.Encoding]::Unicode.GetString([IO.File]::ReadAllBytes($f.FullName))
    foreach ($n in $needles) { if ($txt8.Contains($n) -or $txt16.Contains($n)) { "$($f.Name): $n" } }
}
Check (@($hits).Count -eq 0) "no demo text in clear in any data file ($(@(Get-ChildItem $data -File -Recurse).Count) files scanned)"
if ($hits) { $hits | ForEach-Object { "       $_" } }

""
if ($fail.Count) { "E2E FAILED: $($fail.Count) of $($pass + $fail.Count) checks failed"; exit 1 }
"E2E OK: $pass checks passed"
exit 0
