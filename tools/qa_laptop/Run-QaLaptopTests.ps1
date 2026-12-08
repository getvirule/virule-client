<#
VIRULE: the remaining native tests on the Windows 11 STAGING QA laptop
(owner continuation 2026-12-04, item 1). Read INSTRUCTIONS.md first.

Run it in the DEDICATED Windows test user (not your own user), from this
folder, in Windows PowerShell:

  powershell -ExecutionPolicy Bypass -File .\Run-QaLaptopTests.ps1 -Test check
  powershell -ExecutionPolicy Bypass -File .\Run-QaLaptopTests.ps1 -Test shared -IAmTheQaTestUser
  powershell -ExecutionPolicy Bypass -File .\Run-QaLaptopTests.ps1 -Test install_staging -IAmTheQaTestUser
  powershell -ExecutionPolicy Bypass -File .\Run-QaLaptopTests.ps1 -Test client_repair -IAmTheQaTestUser

Every test except `check` and `superadmin_export` runs ONLY as the Windows
user VIRULEQA (and needs -IAmTheQaTestUser as well).

Tests:
  check              prerequisites only; changes nothing
  residency          tools\residency_test.mjs (the 17 residency scenarios)
  client_requirement tools\client_requirement_test.mjs
  self_update_f      tools\self_update_test.mjs pre --only=F (the uninstall latch scenario)
  shared             the three above, in that order
  install_staging    installs the LIVE staging Client (the staging Setup) and,
                     through it, the LIVE staging Desktop, for THIS user
  client_repair      tools\client_repair_test.mjs (the Desktop repairs a missing Client)
  all                shared, then install_staging, then client_repair
  uninstall_keep     part 3: watches the website's Uninstall VIRULE (keep data)
  reinstall_client   part 3: the staging Setup installs the LIVE Client again
  uninstall_delete   part 3: watches the website's Uninstall VIRULE (delete data)
  superadmin_export  part 4 (optional, YOUR OWN user): copies ONLY the public
                     values of this user's staging Super Admin device key and
                     its ML-DSA-65 key; read-only, changes nothing

The three "shared" harnesses use per-session Windows objects and this user's
HKCU, so they run ONLY where this Windows user has no VIRULE installed and
no VIRULE process runs in this session. Every test's registry footprint is
snapshotted before and restored after, and the restore is proven byte for
byte (reg export). Everything goes to ONE results folder under .\results;
zip that folder and send it back.
#>
param(
    [ValidateSet('check', 'residency', 'client_requirement', 'self_update_f', 'shared', 'install_staging', 'client_repair', 'all',
        'uninstall_keep', 'reinstall_client', 'uninstall_delete', 'superadmin_export')]
    [string]$Test = 'check',
    [switch]$IAmTheQaTestUser,
    [switch]$SelfTestRegistry
)
$ErrorActionPreference = 'Continue'
$Bundle = $PSScriptRoot
$Stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$Name = $env:COMPUTERNAME + '-' + $env:USERNAME + '-' + $Test + '-' + $Stamp
# Written on the local disk while running (a synced folder holds handles on
# fresh files), copied into .\results at the end.
$Results = Join-Path $env:TEMP ("virule-qa-results\" + $Name)
$Final = Join-Path $Bundle ("results\" + $Name)
New-Item -ItemType Directory -Force $Results | Out-Null
$RunLog = Join-Path $Results 'runner.log'
function Say([string]$line) { Write-Host $line; Add-Content -LiteralPath $RunLog -Value $line -Encoding UTF8 }
function Publish-Results {
    New-Item -ItemType Directory -Force $Final | Out-Null
    & robocopy.exe $Results $Final /E /NFL /NDL /NJH /NJS /NP /R:5 /W:2 | Out-Null
    Write-Host "Results: $Final"
}

$RegKeys = [ordered]@{
    'lifecycle' = 'HKCU\Software\VIRULE\Lifecycle'
    'virule'    = 'HKCU\Software\VIRULE'
    'arp'       = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\ViruleClient'
    'classes'   = 'HKCU\Software\Classes\virule'
}
# The login start is ONE value of a shared key: read and written through the
# registry provider (exact string, no command-line quoting).
$RunPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$RunName = 'VIRULE'

function Test-RegKey([string]$k) { & reg.exe query $k 2>$null | Out-Null; return ($LASTEXITCODE -eq 0) }
function Get-RunValue {
    $item = Get-ItemProperty -LiteralPath $RunPath -Name $RunName -ErrorAction SilentlyContinue
    if ($null -eq $item) { return '(absent)' }
    return ('REG_SZ:' + $item.$RunName)
}
function Export-Key([string]$key, [string]$file) {
    if (Test-RegKey $key) { & reg.exe export $key $file /y 2>$null | Out-Null }
    else { [IO.File]::WriteAllText($file, "(absent) " + $key) }
}
function Save-Registry([string]$dir) {
    New-Item -ItemType Directory -Force $dir | Out-Null
    foreach ($n in $RegKeys.Keys) { Export-Key $RegKeys[$n] (Join-Path $dir "$n.reg") }
    [IO.File]::WriteAllText((Join-Path $dir 'run_value.txt'), (Get-RunValue))
}
# Restores ONLY what differs from the snapshot (an unchanged key is never
# deleted and re-imported).
function Restore-Registry([string]$before) {
    $probe = Join-Path $before 'restore-probe'
    New-Item -ItemType Directory -Force $probe | Out-Null
    # Children before parents: the Lifecycle key sits under HKCU\Software\VIRULE.
    foreach ($n in $RegKeys.Keys) {
        $f = Join-Path $before "$n.reg"
        $now = Join-Path $probe "$n.reg"
        Export-Key $RegKeys[$n] $now
        if ((Get-FileHash -LiteralPath $f).Hash -eq (Get-FileHash -LiteralPath $now).Hash) { continue }
        $absent = (Get-Content -Raw -LiteralPath $f).StartsWith('(absent)')
        if (Test-RegKey $RegKeys[$n]) { & reg.exe delete $RegKeys[$n] /f 2>$null | Out-Null }
        if (-not $absent) { & reg.exe import $f 2>$null | Out-Null }
    }
    Remove-Item -LiteralPath $probe -Recurse -Force -ErrorAction SilentlyContinue
    $run = Get-Content -Raw -LiteralPath (Join-Path $before 'run_value.txt')
    if ($run -ne (Get-RunValue)) {
        if ($run -eq '(absent)') { Remove-ItemProperty -LiteralPath $RunPath -Name $RunName -ErrorAction SilentlyContinue }
        else {
            if (-not (Test-Path -LiteralPath $RunPath)) { New-Item -Path $RunPath -Force | Out-Null }
            New-ItemProperty -LiteralPath $RunPath -Name $RunName -PropertyType String -Value $run.Substring(7) -Force | Out-Null
        }
    }
}
function Compare-Registry([string]$a, [string]$b) {
    $bad = 0
    foreach ($f in @('lifecycle.reg', 'virule.reg', 'arp.reg', 'classes.reg', 'run_value.txt')) {
        $ha = (Get-FileHash -LiteralPath (Join-Path $a $f)).Hash
        $hb = (Get-FileHash -LiteralPath (Join-Path $b $f)).Hash
        if ($ha -eq $hb) { Say "    SAME  $f" } else { Say "    DIFF  $f"; $bad++ }
    }
    return $bad
}
# Port 47612 is MACHINE-wide (loopback TCP), not per session: another
# signed-in Windows user's VIRULE Client holding it would be asked to leave by
# a harness. The owner of the listener, or $null.
function Get-PortOwner {
    $l = Get-NetTCPConnection -LocalPort 47612 -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $l) { return $null }
    $proc = Get-CimInstance Win32_Process -Filter "ProcessId=$($l.OwningProcess)"
    if ($proc -and $proc.ExecutablePath) { return $proc.ExecutablePath }
    return "(process $($l.OwningProcess) of another Windows user)"
}
function Test-OwnClientOrFree {
    $o = Get-PortOwner
    if ($null -eq $o) { return $true }
    return ($o -ieq (Join-Path $env:LOCALAPPDATA 'Programs\VIRULE\virule-client.exe'))
}

function Get-SessionVirule {
    $s = (Get-Process -Id $PID).SessionId
    @(Get-Process -Name virule-client, ViruleService, virule, ViruleAdminHost, Virule-Setup -ErrorAction SilentlyContinue |
        Where-Object { $_.SessionId -eq $s } | ForEach-Object { "$($_.Id) $($_.ProcessName) $($_.Path)" })
}
function Get-Prerequisites {
    $p = [ordered]@{}
    $os = Get-CimInstance Win32_OperatingSystem
    $p.windows = "$($os.Caption) $($os.Version)"
    $p.windows11 = ($os.Caption -match 'Windows 11')
    $p.user = $env:USERNAME
    $p.session = (Get-Process -Id $PID).SessionId
    $p.bundle = $Bundle
    $node = Get-Command node -ErrorAction SilentlyContinue
    $p.node = if ($node) { (& node --version) } else { $null }
    $p.node_ok = $false
    if ($p.node -match '^v(\d+)\.') { $p.node_ok = ([int]$Matches[1] -ge 24) }
    $p.mldsa_ok = $false
    if ($p.node_ok) {
        $probe = & node -e "crypto.subtle.generateKey({name:'ML-DSA-65'},true,['sign','verify']).then(()=>console.log('ok'),()=>console.log('no'))" 2>$null
        $p.mldsa_ok = ($probe -eq 'ok')
    }
    $p.virule_installed_for_this_user = (Test-Path (Join-Path $env:LOCALAPPDATA 'Programs\VIRULE'))
    $p.virule_registry_for_this_user = @($RegKeys.Values | Where-Object { Test-RegKey $_ }) + @(if ((Get-RunValue) -ne '(absent)') { 'Run\VIRULE' })
    $p.virule_processes_this_session = Get-SessionVirule
    $p.port_47612_listener = Get-PortOwner
    $p.isolated_for_shared_tests = (-not $p.virule_installed_for_this_user) -and ($p.virule_registry_for_this_user.Count -eq 0) -and
        ($p.virule_processes_this_session.Count -eq 0) -and ($null -eq $p.port_47612_listener)
    return $p
}

function Copy-BundleLocal {
    # Run from the local disk, never from the synced folder (Dropbox holds
    # handles on fresh files and may keep online-only placeholders).
    $work = Join-Path $env:TEMP 'virule-qa-bundle'
    if (Test-Path $work) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
    New-Item -ItemType Directory -Force $work | Out-Null
    & robocopy.exe (Join-Path $Bundle 'dev') (Join-Path $work 'dev') /E /NFL /NDL /NJH /NJS /NP | Out-Null
    return (Join-Path $work 'dev\VIRULE\virule-client')
}

function Invoke-Harness([string]$name, [string[]]$nodeArgs, [string]$repo) {
    Say ""
    Say "=== $name  (node $($nodeArgs -join ' '))"
    $before = Join-Path $Results "$name\registry-before"
    $after = Join-Path $Results "$name\registry-after"
    Save-Registry $before
    $log = Join-Path $Results "$name\$name.log"
    Push-Location $repo
    try {
        & node @nodeArgs 2>&1 | ForEach-Object { $_.ToString() } | Tee-Object -FilePath $log | Out-Host
        $code = $LASTEXITCODE
    } finally { Pop-Location }
    # Leftover sandbox processes of THIS session (a harness that stopped early).
    foreach ($p in Get-Process -Name virule-client, ViruleService -ErrorAction SilentlyContinue) {
        if ($p.SessionId -eq (Get-Process -Id $PID).SessionId -and $p.Path -and $p.Path.StartsWith($env:TEMP, [StringComparison]::OrdinalIgnoreCase)) {
            Say "    stopping a leftover sandbox process: $($p.Id) $($p.Path)"
            Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        }
    }
    Restore-Registry $before
    Save-Registry $after
    Say "  registry restored; compared with the snapshot:"
    $diff = Compare-Registry $before $after
    $counts = (Select-String -LiteralPath $log -Pattern '^\s*\d+ passed, \d+ failed' | Select-Object -Last 1)
    $summary = "{0,-20} exit={1} {2} registry={3}" -f $name, $code, $(if ($counts) { $counts.Line.Trim() } else { '(no count line)' }), $(if ($diff -eq 0) { 'byte-equal' } else { "$diff DIFF" })
    Add-Content -LiteralPath (Join-Path $Results 'summary.txt') -Value $summary -Encoding UTF8
    Say "  $summary"
}

# ---- part 3: the uninstall journey from the staging website ----
$StagingSite = 'https://virule-api-staging.heath-michaels9441.workers.dev/'
$StagingHost = 'virule-api-staging.heath-michaels9441.workers.dev'
function Test-StagingBinary([string]$file) {
    if (-not (Test-Path -LiteralPath $file)) { return $false }
    $b = [IO.File]::ReadAllBytes($file)
    return ([Text.Encoding]::ASCII.GetString($b).Contains($StagingHost) -or [Text.Encoding]::Unicode.GetString($b).Contains($StagingHost))
}
function Read-NewText([string]$file, [ref]$pos) {
    if (-not (Test-Path -LiteralPath $file)) { return '' }
    try {
        $fs = [IO.File]::Open($file, 'Open', 'Read', 'ReadWrite, Delete')
        try {
            if ($fs.Length -lt $pos.Value) { $pos.Value = 0 }
            $fs.Seek($pos.Value, 'Begin') | Out-Null
            $t = (New-Object IO.StreamReader($fs)).ReadToEnd()
            $pos.Value = $fs.Length
            return $t
        } finally { $fs.Close() }
    } catch { return '' }
}
# Watches one website uninstall: the Client's own log lines are copied as
# they are written (the uninstall removes the client log folder in both
# modes), the helper's %TEMP%\virule-uninstall.log tells the end, then the
# state is checked. Nothing here starts the uninstall: the owner clicks.
function Invoke-UninstallWatch([string]$name, [bool]$deleteData) {
    Say ''
    Say "=== $name"
    $dir = Join-Path $Results $name
    New-Item -ItemType Directory -Force $dir | Out-Null
    $exe = Join-Path $env:LOCALAPPDATA 'Programs\VIRULE\virule-client.exe'
    if ((Get-PortOwner) -ine $exe) { Say "REFUSED $name : this user's VIRULE Client is not the one running on port 47612 (owner: $(Get-PortOwner))."; return }
    if (-not (Test-StagingBinary $exe)) { Say "REFUSED $name : the installed Client is not a STAGING build."; return }
    # A Client that lists the `uninstall_c1` capability (0.9.39; `uninstall_h1`
    # before it) accepts ONLY the hybrid authorization (src/client/bridge.hpp,
    # uninstall_authorization.hpp), so its "accepted" line below is the hybrid one.
    $b = [IO.File]::ReadAllBytes($exe)
    $bt = [Text.Encoding]::ASCII.GetString($b); $advertisesH1 = $bt.Contains('"uninstall_c1"') -or $bt.Contains('"uninstall_h1"'); $bt = $null
    $b = $null
    Save-Registry (Join-Path $dir 'registry-before')
    $clientLog = Join-Path $env:LOCALAPPDATA 'VIRULE\client\logs\virule-client.log'
    $tempLog = Join-Path $env:TEMP 'virule-uninstall.log'
    $cpos = 0; if (Test-Path $clientLog) { $cpos = (Get-Item $clientLog).Length }
    $tpos = 0; if (Test-Path $tempLog) { $tpos = (Get-Item $tempLog).Length }
    $choice = if ($deleteData) { "TICK 'Delete local data', then click 'Uninstall & Delete Data'" } else { "leave 'Delete local data' UNTICKED, then click 'Uninstall'" }
    if ($deleteData) {
        # Part 3 step 4: Edge allowed the site in step 2, so the page connects
        # by itself; with only the Client installed, Get VIRULE Dev Tools
        # would install the Desktop again.
        Say "NOW, in Microsoft Edge: open $StagingSite . The page connects by itself and 'Uninstall VIRULE' is at the bottom. Do NOT click 'Finish installing' or 'Get VIRULE Dev Tools' (either installs the Desktop again)."
        Say "Click 'Uninstall VIRULE'. In 'Uninstall VIRULE?' $choice."
        Say "If 'Uninstall VIRULE' is not there: refresh once; then close Edge and open the address again; if still not there, close this window and send the results."
    } else {
        # Part 3 step 2: this user's Edge has never been asked, and the page
        # opens its connection only once Edge allows it (site-passive-detection.md);
        # its one in-page ask is Get VIRULE Dev Tools, which on this PC records
        # Dev Tools in the client folder (this uninstall removes it) and opens the Desktop.
        Say "NOW, in Microsoft Edge: open $StagingSite . Click 'Get VIRULE Dev Tools' (top right). Edge asks whether the site may access other apps and services on this device: click Allow."
        Say "The page connects; if the VIRULE Desktop opens, CLOSE its window. Then at the bottom of the page click 'Uninstall VIRULE'. In 'Uninstall VIRULE?' $choice."
        Say "If the page says 'Your browser is blocking access to VIRULE.' or 'Uninstall VIRULE' does not appear within a minute after a refresh, close this window and send the results."
    }
    Say 'Waiting up to 20 minutes for the uninstall to finish (do not close this window)...'
    $clientLines = New-Object System.Collections.Generic.List[string]
    $helperText = ''
    $deadline = (Get-Date).AddMinutes(20)
    $outcome = 'timed out'
    while ((Get-Date) -lt $deadline) {
        $t = Read-NewText $clientLog ([ref]$cpos)
        foreach ($l in ($t -split "`r?`n")) { if ($l) { $clientLines.Add($l) } }
        $helperText += Read-NewText $tempLog ([ref]$tpos)
        if ($helperText -match 'helper: uninstall complete') { $outcome = 'complete'; break }
        if ($helperText -match 'removal blocked|did not complete|failure card') { $outcome = 'failed'; break }
        Start-Sleep -Milliseconds 250
    }
    Start-Sleep -Seconds 3
    [IO.File]::WriteAllLines((Join-Path $dir 'client-log-during-uninstall.txt'), [string[]]$clientLines)
    [IO.File]::WriteAllText((Join-Path $dir 'helper-log.txt'), $helperText)
    Save-Registry (Join-Path $dir 'registry-after')
    $mode = if ($deleteData) { 'delete local data' } else { 'keep local data' }
    $data = Join-Path $env:LOCALAPPDATA 'VIRULE'
    $checks = [ordered]@{
        'the installed Client lists the uninstall_c1 (or older uninstall_h1) capability (it accepts only the hybrid authorization)' = $advertisesH1
        "the uninstall finished ($outcome)" = ($outcome -eq 'complete')
        "the Client accepted the HYBRID authorization: 'bridge: verified uninstall authorization accepted ($mode)'" = [bool]($clientLines | Where-Object { $_ -like "*bridge: verified uninstall authorization accepted ($mode)*" })
        'no authorization refusal was logged' = -not [bool]($clientLines | Where-Object { $_ -like '*uninstall authorization refused*' -or $_ -like '*uninstall refused (invalid authorization)*' })
        'the install folder is gone (Programs\VIRULE)' = -not (Test-Path (Join-Path $env:LOCALAPPDATA 'Programs\VIRULE'))
        'the Apps & Features entry is gone' = -not (Test-RegKey 'HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\ViruleClient')
        'the login start (Run VIRULE) is gone' = ((Get-RunValue) -eq '(absent)')
        'virule:// is unregistered' = -not (Test-RegKey 'HKCU\Software\Classes\virule')
        'the uninstall intent latch is cleared' = -not (Test-RegKey 'HKCU\Software\VIRULE\Lifecycle')
        'the client state folder is gone (VIRULE\client)' = -not (Test-Path (Join-Path $data 'client'))
    }
    if ($deleteData) { $checks['the local data folder is gone (VIRULE)'] = -not (Test-Path $data) }
    else { $checks['the local data is kept (VIRULE\security\dev_machine.cred still there)'] = (Test-Path (Join-Path $data 'security\dev_machine.cred')) }
    $pass = 0; $fail = 0
    foreach ($k in $checks.Keys) { if ($checks[$k]) { $pass++; Say "  ok    $k" } else { $fail++; Say "  FAIL  $k" } }
    Say "  $pass passed, $fail failed"
    Add-Content -LiteralPath (Join-Path $Results 'summary.txt') -Value ("{0,-20} {1} passed, {2} failed" -f $name, $pass, $fail) -Encoding UTF8
}

# ---- the registry self-test (a THROWAWAY key only; nothing of VIRULE) ----
if ($SelfTestRegistry) {
    $base = 'HKCU\Software\VIRULE-QA-RUNNER-SELFTEST'
    $RegKeys = [ordered]@{ 'lifecycle' = "$base\Keys\Lifecycle"; 'virule' = "$base\Keys"; 'arp' = "$base\Arp"; 'classes' = "$base\Classes" }
    $RunPath = 'HKCU:\Software\VIRULE-QA-RUNNER-SELFTEST\Run'
    & reg.exe delete $base /f 2>$null | Out-Null
    & reg.exe add "$base\Keys\Lifecycle" /v Kept /t REG_DWORD /d 1 /f | Out-Null
    New-Item -Path "HKCU:\Software\VIRULE-QA-RUNNER-SELFTEST\Arp" -Force | Out-Null
    New-ItemProperty -LiteralPath "HKCU:\Software\VIRULE-QA-RUNNER-SELFTEST\Arp" -Name UninstallString -PropertyType String -Value '"C:\x y\a.exe" --uninstall' -Force | Out-Null
    New-Item -Path $RunPath -Force | Out-Null
    $quotedValue = '"C:\Users\Some One\AppData\Local\Programs\VIRULE\virule-client.exe"'
    New-ItemProperty -LiteralPath $RunPath -Name $RunName -PropertyType String -Value $quotedValue -Force | Out-Null
    $b = Join-Path $Results 'selftest-before'; $a = Join-Path $Results 'selftest-after'
    Save-Registry $b
    # What a harness might do: delete a key, create one, add a value, change the quoted Run value.
    & reg.exe delete "$base\Arp" /f | Out-Null
    & reg.exe add "$base\Classes" /v Added /t REG_SZ /d x /f | Out-Null
    & reg.exe add "$base\Keys\Lifecycle" /v UninstallInProgress /t REG_DWORD /d 1 /f | Out-Null
    Set-ItemProperty -LiteralPath $RunPath -Name $RunName -Value 'changed'
    Restore-Registry $b
    Save-Registry $a
    Say 'registry self-test on a throwaway key, restore compared byte for byte:'
    $diff = Compare-Registry $b $a
    $runBack = (Get-ItemProperty -LiteralPath $RunPath -Name $RunName).$RunName
    $quoted = ($runBack -ceq $quotedValue)
    Say "    quoted Run value restored exactly: $quoted"
    # An unchanged snapshot restores to itself without touching anything.
    Restore-Registry $a
    Save-Registry (Join-Path $Results 'selftest-again')
    $diff2 = Compare-Registry $a (Join-Path $Results 'selftest-again')
    & reg.exe delete $base /f 2>$null | Out-Null
    Publish-Results
    exit $(if ($diff -eq 0 -and $diff2 -eq 0 -and $quoted) { 0 } else { 1 })
}

# ---- run ----
$QaUser = 'VIRULEQA'   # the dedicated throwaway Windows user (INSTRUCTIONS.md)
Say "VIRULE QA laptop runner: test=$Test results=$Results"
$pre = Get-Prerequisites
$pre | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $Results 'prerequisites.json') -Encoding UTF8
foreach ($k in $pre.Keys) { Say ("  {0,-34} {1}" -f $k, (@($pre[$k]) -join '; ')) }
$problems = @()
if (-not $pre.node_ok) { $problems += 'Node.js 24 or newer is required: run  winget install OpenJS.NodeJS.LTS  then open a NEW PowerShell window.' }
elseif (-not $pre.mldsa_ok) { $problems += 'This Node.js has no ML-DSA-65 WebCrypto: install the current LTS (winget install OpenJS.NodeJS.LTS).' }
if (-not $pre.windows11) { $problems += 'Not Windows 11: run this on the staging QA laptop.' }
foreach ($p in $problems) { Say "PROBLEM: $p" }
if ($Test -eq 'check') {
    Say ''
    if ($pre.isolated_for_shared_tests) { Say 'This user is ISOLATED: no VIRULE install, registry or process here. The shared tests may run in this user.' }
    else { Say 'This user is NOT isolated for the shared tests (VIRULE is installed, registered or running here, or another signed-in user holds port 47612). Use the dedicated QA test user and sign every other user out.' }
    Say "check done; nothing was changed."
    Publish-Results
    exit $(if ($problems.Count) { 1 } else { 0 })
}
# ---- part 4 (optional): the PUBLIC values of this user's staging Super Admin
# device, for superadmin_device_register.mjs on the development laptop. It
# writes copies holding only the public fields (never a protected blob), so
# the files can travel; it reads nothing else and changes nothing.
if ($Test -eq 'superadmin_export') {
    $sec = Join-Path $env:LOCALAPPDATA 'VIRULE\security'
    $cred = Join-Path $sec 'super_admin_device.staging.cred'
    $side = Join-Path $sec 'super_admin_device.staging.pq.cred'
    $outDir = Join-Path $Results 'superadmin-device-public'
    New-Item -ItemType Directory -Force $outDir | Out-Null
    if (-not (Test-Path -LiteralPath $cred) -or -not (Test-Path -LiteralPath $side)) {
        Say "REFUSED: no staging Super Admin device here ($cred and its .pq.cred). Open the Dashboard once with the staging VIRULE Desktop (alpha.94 or newer), close it, then run this again."
        Publish-Results; exit 1
    }
    $c = Get-Content -Raw -LiteralPath $cred | ConvertFrom-Json
    $p = Get-Content -Raw -LiteralPath $side | ConvertFrom-Json
    if ($c.version -ne 1 -or $c.public_key -notmatch '^[0-9a-f]{64}$' -or $p.version -ne 1 -or $p.ed25519_public_key -ne $c.public_key -or -not $p.mldsa65_public_key) {
        Say 'REFUSED: the device credential and its ML-DSA-65 sidecar do not belong together. Open the Dashboard once more (the Desktop replaces the sidecar), close it, then run this again.'
        Publish-Results; exit 1
    }
    $utf8 = New-Object Text.UTF8Encoding($false)
    [IO.File]::WriteAllText((Join-Path $outDir 'super_admin_device.staging.cred'), (@{ version = 1; public_key = $c.public_key } | ConvertTo-Json -Compress), $utf8)
    [IO.File]::WriteAllText((Join-Path $outDir 'super_admin_device.staging.pq.cred'),
        ([ordered]@{ version = 1; ed25519_public_key = $p.ed25519_public_key; mldsa65_public_key = $p.mldsa65_public_key } | ConvertTo-Json -Compress), $utf8)
    Say "device key (Ed25519): $($c.public_key)"
    Say "exported the PUBLIC values only to: $Final\superadmin-device-public"
    Say 'Copy that folder to the development laptop (INSTRUCTIONS.md, part 4 b).'
    Publish-Results
    exit 0
}

if ($env:USERNAME -ne $QaUser) {
    Say "REFUSED: -Test $Test runs only as the Windows user $QaUser (this is $env:USERNAME). Nothing was changed."
    Publish-Results; exit 1
}
if ($problems.Count) { Say 'Fix the problems above first.'; Publish-Results; exit 1 }
if (-not $IAmTheQaTestUser) { Say 'REFUSED: pass -IAmTheQaTestUser as well (INSTRUCTIONS.md, part 1).'; Publish-Results; exit 1 }

$repo = Copy-BundleLocal
$shared = @('residency', 'client_requirement', 'self_update_f')
$plan = switch ($Test) {
    'shared' { $shared }
    'all' { $shared + @('install_staging', 'client_repair') }
    default { @($Test) }
}
foreach ($t in $plan) {
    if ($shared -contains $t) {
        $now = Get-Prerequisites
        if (-not $now.isolated_for_shared_tests) {
            Say "REFUSED $t : not isolated (VIRULE installed, registered or running in this user, or ANY Windows user's VIRULE holding port 47612: sign the other users out)."
            Add-Content -LiteralPath (Join-Path $Results 'summary.txt') -Value ("{0,-20} REFUSED (not isolated)" -f $t) -Encoding UTF8
            continue
        }
    } elseif (-not (Test-OwnClientOrFree)) {
        Say "REFUSED $t : port 47612 is held by $(Get-PortOwner), not by this user's own VIRULE Client. Sign the other Windows users out first."
        Add-Content -LiteralPath (Join-Path $Results 'summary.txt') -Value ("{0,-20} REFUSED (47612 held by another user)" -f $t) -Encoding UTF8
        continue
    }
    switch ($t) {
        'residency' { Invoke-Harness 'residency' @('tools\residency_test.mjs') $repo }
        'client_requirement' { Invoke-Harness 'client_requirement' @('tools\client_requirement_test.mjs') $repo }
        'self_update_f' { Invoke-Harness 'self_update_f' @('tools\self_update_test.mjs', 'pre', '--only=F') $repo }
        'install_staging' {
            Say ''
            Say '=== install_staging: the LIVE staging Client through the staging Setup, then the LIVE staging Desktop through the Client'
            $existing = Join-Path $env:LOCALAPPDATA 'Programs\VIRULE\virule-client.exe'
            if (-not (Test-Path $existing)) {
                $setup = Join-Path $repo 'build\Release\x64\staging\Virule-Setup.exe'
                $setupLocal = Join-Path $env:TEMP 'Virule-Setup-staging.exe'
                Copy-Item -LiteralPath $setup -Destination $setupLocal -Force
                Say "  starting the staging Setup: $setupLocal  (let its window finish)"
                Start-Process -FilePath $setupLocal
            }
            Push-Location $repo
            try {
                & node tools\client_repair_test.mjs --qa-test-user --install-desktop "--results=$(Join-Path $Results 'install_staging')" 2>&1 |
                    ForEach-Object { $_.ToString() } | Tee-Object -FilePath (Join-Path $Results 'install_staging.log') | Out-Host
                $code = $LASTEXITCODE
            } finally { Pop-Location }
            Add-Content -LiteralPath (Join-Path $Results 'summary.txt') -Value ("{0,-20} exit={1}" -f 'install_staging', $code) -Encoding UTF8
        }
        'client_repair' { Invoke-Harness 'client_repair' @('tools\client_repair_test.mjs', '--qa-test-user', "--results=$(Join-Path $Results 'client_repair')") $repo }
        'uninstall_keep' { Invoke-UninstallWatch 'uninstall_keep' $false }
        'uninstall_delete' { Invoke-UninstallWatch 'uninstall_delete' $true }
        'reinstall_client' {
            Say ''
            Say '=== reinstall_client: the staging Setup installs the LIVE staging Client again'
            if (Test-Path (Join-Path $env:LOCALAPPDATA 'Programs\VIRULE\virule-client.exe')) { Say '  the Client is already installed; nothing to do' }
            else {
                $setupLocal = Join-Path $env:TEMP 'Virule-Setup-staging.exe'
                Copy-Item -LiteralPath (Join-Path $repo 'build\Release\x64\staging\Virule-Setup.exe') -Destination $setupLocal -Force
                Say "  starting the staging Setup (let its window finish): $setupLocal"
                Start-Process -FilePath $setupLocal
                $exe = Join-Path $env:LOCALAPPDATA 'Programs\VIRULE\virule-client.exe'
                $deadline = (Get-Date).AddMinutes(10)
                while ((Get-Date) -lt $deadline -and ((Get-PortOwner) -ine $exe)) { Start-Sleep -Seconds 3 }
            }
            $ok = ((Get-PortOwner) -ieq (Join-Path $env:LOCALAPPDATA 'Programs\VIRULE\virule-client.exe'))
            Say $(if ($ok) { '  ok    the staging Client is installed and running' } else { '  FAIL  the staging Client is not running after 10 minutes' })
            Add-Content -LiteralPath (Join-Path $Results 'summary.txt') -Value ("{0,-20} {1}" -f 'reinstall_client', $(if ($ok) { 'ok' } else { 'FAIL' })) -Encoding UTF8
        }
    }
}
Say ''
Say '--- summary'
if (Test-Path (Join-Path $Results 'summary.txt')) { Get-Content (Join-Path $Results 'summary.txt') | ForEach-Object { Say $_ } }
Say "Done. Zip the results folder and send it back."
Publish-Results
