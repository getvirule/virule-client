# THE CANONICAL SETUP GATE'S REFUSALS (helpers\approve_canonical_setup.ps1;
# owner answer 2026-12-11, "Change the gate": a staging-only re-cut can be
# pinned, production's Setup binary and pin stay exactly as they are).
#
# Runs the REAL script against the REAL pin, ONLY in ways that must be
# refused before anything is written, and proves afterwards that
# release\setup (the pin and both binaries) is byte-identical. It never
# builds, signs or pins a Setup (the accepted staging-only path needs a
# signed staging candidate, which only the owner-authorized re-cut has).
#
# Usage: powershell -ExecutionPolicy Bypass -File tests\canonical_setup\approve_gate_test.ps1
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$gate = Join-Path $root 'helpers\approve_canonical_setup.ps1'
$setupRoot = Join-Path $root 'release\setup'
$scratch = Join-Path $env:TEMP ('virule-approve-gate-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force $scratch | Out-Null

function Get-TreeHashes {
    Get-ChildItem -LiteralPath $setupRoot -Recurse -File | Sort-Object FullName |
        ForEach-Object { $_.FullName + '=' + (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash }
}
$before = (Get-TreeHashes) -join "`n"

# An UNSIGNED stand-in candidate (never a Setup).
$unsigned = Join-Path $scratch 'Virule-Setup.exe'
[IO.File]::WriteAllBytes($unsigned, [byte[]](0x4D, 0x5A, 0, 0))

$pass = 0; $fail = 0
function Expect-Refused([string]$what, [string[]]$argv, [string]$needle) {
    $ErrorActionPreference = 'Continue'
    $out = & powershell -NoProfile -ExecutionPolicy Bypass -File $gate @argv 2>&1 | Out-String
    $refused = ($LASTEXITCODE -ne 0) -and ($out -match 'CANONICAL SETUP REFUSED') -and ($out -match [regex]::Escape($needle))
    if ($refused) { $script:pass++; Write-Host "  ok   $what" }
    else { $script:fail++; Write-Host "  FAIL $what`n$out" }
}

Expect-Refused 'staging alone without -StagingOnly is refused (both-together rule kept)' `
    @('-Staging', $unsigned, '-SourceCommit', 'test', '-Replace') 'BOTH downloaders together'
Expect-Refused 'production alone is refused, also with -StagingOnly' `
    @('-Production', $unsigned, '-SourceCommit', 'test', '-Replace', '-StagingOnly') 'never -Production'
Expect-Refused 'production alone without -StagingOnly is refused' `
    @('-Production', $unsigned, '-SourceCommit', 'test', '-Replace') 'BOTH downloaders together'
Expect-Refused '-StagingOnly with both candidates is refused' `
    @('-Production', $unsigned, '-Staging', $unsigned, '-SourceCommit', 'test', '-Replace', '-StagingOnly') 'never -Production'
Expect-Refused '-StagingOnly without -Replace is refused' `
    @('-Staging', $unsigned, '-SourceCommit', 'test', '-StagingOnly') 'already pinned'
Expect-Refused '-StagingOnly: an unsigned staging candidate is refused (every staging check still applies)' `
    @('-Staging', $unsigned, '-SourceCommit', 'test', '-Replace', '-StagingOnly') 'is not validly signed'
# The canonical PRODUCTION Setup offered as the staging candidate: signed and
# timestamped, but the wrong environment.
$prodCanon = Join-Path $setupRoot 'production\Virule-Setup.exe'
Expect-Refused '-StagingOnly: a production Setup offered as staging is refused (environment identity)' `
    @('-Staging', $prodCanon, '-SourceCommit', 'test', '-Replace', '-StagingOnly') 'is not a Staging Setup'

$after = (Get-TreeHashes) -join "`n"
if ($after -eq $before) { $pass++; Write-Host '  ok   release\setup (pin and both binaries) is byte-identical afterwards' }
else { $fail++; Write-Host '  FAIL release\setup changed' }

Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "$pass passed, $fail failed"
if ($fail -ne 0) { exit 1 }
exit 0
