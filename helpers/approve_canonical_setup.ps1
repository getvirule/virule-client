# APPROVE THE CANONICAL VIRULE SETUPS (helpers\canonical_setup.ps1).
#
# The ONE way a Setup binary becomes canonical. Normal releases never run
# this: they publish the pinned binaries unchanged. Both Setups are
# PERMANENT (owner ruling 2026-10-19). A re-cut happens only when the owner
# explicitly authorizes a change to Setup itself, and then BOTH downloaders
# are re-cut TOGETHER from ONE source commit, signed and verified together:
#
#   1. helpers\build.ps1 -Stage setup -Environment Production
#      helpers\build.ps1 -Stage setup -Environment Staging
#   2. sign both exact files with the VIRULE identity (sign_client_setup)
#   3. this script with -Production, -Staging, -SourceCommit and -Replace,
#      which verifies each signature, timestamp and environment, copies both
#      into release\setup\<environment>\ and pins their SHA-256 and size;
#      then commit release\setup\ and publish.
#
# It refuses to replace one environment alone, with ONE exception:
#
# A STAGING-ONLY RE-CUT (owner answer 2026-12-11, "Change the gate": a
# staging-only re-cut can be pinned; production's Setup binary and pin stay
# exactly as they are). -StagingOnly with -Replace and -Staging (never
# -Production): the candidate passes EVERY check a staging Setup always
# passes (signature, VIRULE signer, timestamp, staging release repository
# and no production one); the canonical production Setup must still verify
# against its pin (file, size, SHA-256, signature, environment) BEFORE
# anything is written, its pin entry is carried over field for field, and
# after the write the production entry and binary are checked again to be
# exactly what they were. The staging entry records its own sourceCommit, so
# the two Setups may then come from different commits. A production Setup is
# never replaced alone.
#
# The other single-environment approval is pinning an environment that has
# no pin yet (the first staging Setup, 2026-10-19).
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File helpers\approve_canonical_setup.ps1 `
#       -Production <signed exe> -Staging <signed exe> -SourceCommit <sha> -Replace
#   powershell -ExecutionPolicy Bypass -File helpers\approve_canonical_setup.ps1 `
#       -Staging <signed exe> -SourceCommit <sha>        # only while unpinned
#   powershell -ExecutionPolicy Bypass -File helpers\approve_canonical_setup.ps1 `
#       -Staging <signed exe> -SourceCommit <sha> -Replace -StagingOnly

param(
    [string]$Production,
    [string]$Staging,
    [Parameter(Mandatory = $true)][string]$SourceCommit,
    [switch]$Replace,
    [switch]$StagingOnly
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'canonical_setup.ps1')

$pin = Read-CanonicalSetupPin
$given = [ordered]@{}
if ($Production) { $given['production'] = $Production }
if ($Staging) { $given['staging'] = $Staging }
if ($given.Count -eq 0) { Stop-CanonicalSetup 'name at least one signed Setup (-Production / -Staging)' }

$replacing = @($given.Keys | Where-Object { $null -ne $pin.$_ })
if ($replacing.Count -gt 0) {
    if (-not $Replace) {
        Stop-CanonicalSetup ("already pinned: {0}. Setup is permanent; pass -Replace only for an owner-authorized change to Setup itself." -f ($replacing -join ', '))
    }
    if ($StagingOnly) {
        if ($Production -or -not $Staging) {
            Stop-CanonicalSetup '-StagingOnly replaces the staging Setup alone: pass -Staging and never -Production'
        }
    } elseif ($given.Count -ne 2) {
        Stop-CanonicalSetup 'a Setup change re-cuts BOTH downloaders together: pass -Production and -Staging, built from the same commit (or -StagingOnly with -Staging for a staging-only re-cut)'
    }
} elseif ($StagingOnly) {
    Stop-CanonicalSetup '-StagingOnly is a re-cut of the pinned staging Setup: pass -Staging and -Replace'
}

# A staging-only re-cut leaves production exactly as it is: the canonical
# production Setup must verify against its pin now, and is compared again
# after the write.
$productionBefore = $null
if ($StagingOnly) {
    if ($null -eq $pin.production) { Stop-CanonicalSetup '-StagingOnly needs the pinned production Setup, and none is pinned' }
    $productionBefore = Get-CanonicalSetup 'Production'
    $productionPinBefore = ($pin.production | ConvertTo-Json -Depth 4 -Compress)
}

# Verify every candidate before anything is copied or pinned.
foreach ($k in $given.Keys) {
    $envName = if ($k -eq 'production') { 'Production' } else { 'Staging' }
    Assert-SetupFile $given[$k] $envName "the candidate $envName Setup"
}

$out = [ordered]@{}
foreach ($k in 'production', 'staging') {
    if (-not $given.Contains($k)) { $out[$k] = $pin.$k; continue }
    $rel = "$k/Virule-Setup.exe"
    $dest = Join-Path $script:CanonicalSetupRoot $rel
    New-Item -ItemType Directory -Force (Split-Path -Parent $dest) | Out-Null
    if ((Resolve-Path -LiteralPath $given[$k]).Path -ne $dest) { Copy-Item -LiteralPath $given[$k] -Destination $dest -Force }
    $sig = Get-AuthenticodeSignature -LiteralPath $dest
    $out[$k] = [ordered]@{
        file             = $rel
        sha256           = (Get-SetupSha256 $dest)
        size             = (Get-Item -LiteralPath $dest).Length
        setupVersion     = [string](Get-Item -LiteralPath $dest).VersionInfo.FileVersion
        sourceCommit     = $SourceCommit
        signer           = $script:CanonicalSigner
        signerThumbprint = $sig.SignerCertificate.Thumbprint
        approved         = (Get-Date).ToString('yyyy-MM-dd')
    }
}
($out | ConvertTo-Json -Depth 4) | Out-File -Encoding ascii -LiteralPath $script:CanonicalSetupPin

if ($StagingOnly) {
    $after = Read-CanonicalSetupPin
    if (($after.production | ConvertTo-Json -Depth 4 -Compress) -ne $productionPinBefore) {
        Stop-CanonicalSetup 'the production pin entry changed during a staging-only re-cut (restore release\setup\canonical_setup.json from git)'
    }
    $productionAfter = Get-CanonicalSetup 'Production'
    if ($productionAfter.Sha256 -ne $productionBefore.Sha256 -or $productionAfter.Size -ne $productionBefore.Size) {
        Stop-CanonicalSetup 'the production Setup changed during a staging-only re-cut'
    }
    Write-Host "OK:   production Setup unchanged: sha256=$($productionAfter.Sha256)" -ForegroundColor Green
}

foreach ($k in $given.Keys) {
    $envName = if ($k -eq 'production') { 'Production' } else { 'Staging' }
    $c = Get-CanonicalSetup $envName
    Write-Host "OK:   canonical $envName Setup approved: sha256=$($c.Sha256) size=$($c.Size) version=$($c.Version)" -ForegroundColor Green
}
Write-Host '      Commit release\setup\ and publish; normal releases reuse it unchanged.'
