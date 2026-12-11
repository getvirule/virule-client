# SETUP LOADS ITS SYSTEM DLLS ONLY FROM SYSTEM32 (owner answer 2026-12-11,
# "Harden in the re-cut"; the Client's audit L-24 rule).
#
# Always (source): wWinMain's first statement is
# SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32), and
# setup\virule_setup.vcxproj delay-loads every non-KnownDLL that the pinned
# Setups import today.
# With -Setup <exe> (a freshly built Setup, at the re-cut, before signing):
# no DLL outside this computer's KnownDLLs is in its ordinary import table;
# every such DLL is a DELAY import.
#
# Usage: powershell -ExecutionPolicy Bypass -File tests\setup_dll_hardening\check.ps1 [-Setup <exe>]
param([string]$Setup)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$vcvars = 'C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat'
$pass = 0; $fail = 0
function Check([string]$what, [bool]$ok, [string]$detail = '') {
    if ($ok) { $script:pass++; Write-Host "  ok   $what" } else { $script:fail++; Write-Host "  FAIL $what $detail" }
}
function Dumpbin([string]$argsLine) {
    $ErrorActionPreference = 'Continue'
    return (& cmd /c "call `"$vcvars`" >NUL 2>&1 && dumpbin /nologo $argsLine" 2>&1 | Out-String)
}

$known = @((Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs').GetValueNames() |
    ForEach-Object { [string](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs').$_ } |
    ForEach-Object { $_.ToLowerInvariant() })

# 1. The first statement of wWinMain.
$main = Get-Content -Raw (Join-Path $root 'src\setup\main.cpp')
$m = [regex]::Match($main, 'int WINAPI wWinMain\([^)]*\)\s*\{((?:\s*//[^\n]*\n)*)\s*([^;]+);')
Check 'wWinMain starts with SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)' `
    ($m.Success -and $m.Groups[2].Value.Trim() -eq 'SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)')

# 2. The delay-load list covers the pinned Setups' non-KnownDLL imports.
$proj = [xml](Get-Content -Raw (Join-Path $root 'setup\virule_setup.vcxproj'))
$ns = @{ m = 'http://schemas.microsoft.com/developer/msbuild/2003' }
$delay = @((Select-Xml -Xml $proj -XPath '//m:DelayLoadDLLs' -Namespace $ns | Select-Object -First 1).Node.InnerText.Split(';') |
    Where-Object { $_ -and $_ -notlike '%*' } | ForEach-Object { $_.ToLowerInvariant() })
$libs = (Select-Xml -Xml $proj -XPath '//m:Link/m:AdditionalDependencies' -Namespace $ns | Select-Object -First 1).Node.InnerText
Check 'delayimp.lib is linked' ($libs -match 'delayimp\.lib')
foreach ($envName in 'production', 'staging') {
    $exe = Join-Path $root "release\setup\$envName\Virule-Setup.exe"
    $deps = Dumpbin "/dependents `"$exe`""
    $dlls = @([regex]::Matches($deps, '(?im)^\s+(\S+\.dll)\s*$') | ForEach-Object { $_.Groups[1].Value.ToLowerInvariant() })
    $missing = @($dlls | Where-Object { ($known -notcontains $_) -and ($delay -notcontains $_) })
    Check "the pinned $envName Setup's non-KnownDLL imports are all in DelayLoadDLLs" ($missing.Count -eq 0) ($missing -join ', ')
}

# 3. A built Setup: no non-KnownDLL in the ordinary import table.
if ($Setup) {
    $imports = Dumpbin "/imports `"$Setup`""
    $split = $imports.IndexOf('delay load imports')
    $ordinary = if ($split -ge 0) { $imports.Substring(0, $split) } else { $imports }
    $direct = @([regex]::Matches($ordinary, '(?im)^\s{4}(\S+\.dll)\s*$') | ForEach-Object { $_.Groups[1].Value.ToLowerInvariant() } | Sort-Object -Unique)
    $bad = @($direct | Where-Object { $known -notcontains $_ })
    Check "the built Setup imports only KnownDLLs directly ($($direct -join ', '))" ($bad.Count -eq 0) ($bad -join ', ')
}

Write-Host "$pass passed, $fail failed"
if ($fail -ne 0) { exit 1 }
exit 0
