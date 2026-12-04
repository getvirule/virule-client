# VIRULE STAGING client publisher: pushes the CANONICAL SIGNED staging
# Virule-Setup.exe, the UNSIGNED staging virule-client.exe and
# ViruleService.exe and their manifest.json to the FIXED `client-staging` tag
# on the staging release repository.
#
# SETUP IS NEVER BUILT FOR A STAGING RELEASE (owner ruling 2026-10-19): the
# Setup published here is ALWAYS release\setup\staging\Virule-Setup.exe,
# signed with the VIRULE identity once and verified against its pinned
# SHA-256 and size (helpers\canonical_setup.ps1). A missing, modified or
# unsigned canonical Setup fails the publish, and the published copy is
# re-downloaded and checked again. The client and the service stay unsigned
# staging builds (kRequireAuthenticode = false in a staging Setup).
#
# WHY THIS IS A SEPARATE SCRIPT FROM publish.ps1. Not because the logic
# differs, but because the two REFUSALS differ and both must stay absolute:
#
#   publish.ps1 (production) refuses to publish anything unsigned, and
#   refuses to rewrite a published client version.
#
#   this script refuses to publish a PRODUCTION-configured binary, and
#   refuses to touch a production repository or tag. It never signs and
#   always clobbers the client, service and manifest, because a staging
#   client build is re-cut freely; Setup is the one pinned staging asset.
#
# The structural guard that makes the first refusal real: a staging build
# has the staging Worker hostname compiled into it (the environment seam in
# src\shared\environment.hpp). This script reads the bytes of each artifact
# and refuses if that marker is absent or if the production host is present,
# so a production binary cannot be published here even by pointing the
# script at the wrong directory.
#
# WHY A FIXED TAG. The staging release repository also carries the Admin
# packages, so its "latest" release means whichever release was cut last,
# which is not a client pointer. Staging therefore reads a fixed tag, and
# the staging build has that exact URL compiled in.
#
# THE MANIFEST IS HYBRID-SIGNED (owner brief 2026-12-03 item 10; VIRULE
# docs/specs/post-quantum-cryptography.md sections 7 and 14 W5). After the
# existing members, manifest.json carries "serial":N and "signature":"vh1..."
# made by VIRULE\v2_mvp\helpers\hybrid_sign.mjs with the STAGING manifest key
# s-manifest-1 (custody VIRULE_SECURITY\pqc-staging\, read by that tool only,
# never printed). serial = max(now, the published manifest's serial + 1); a
# published manifest that cannot be read refuses (absent or unsigned = 0). A
# Client or Desktop built from that source refuses an unsigned, wrongly signed
# or lower-serial manifest. The uploaded bytes are the signed bytes, re-
# downloaded and compared. -Validate proves the key (a probe; no manifest
# signature is minted) and uploads nothing. This is manifest signing, not
# artifact signing: the binaries stay unsigned staging builds.
#
# -ResignLive: THE LIVE POINTER, SIGNED IN PLACE (spec section 12; what
# release_staging.ps1 -Stage admin runs when client-staging is still
# unsigned). Nothing is built or uploaded but manifest.json: the live
# manifest must be unsigned and byte for byte this publisher's own form; the
# client and service it names are downloaded and must match its size and
# SHA-256 pins (and carry the staging host); then the SAME bytes plus
# "serial" and "signature" replace manifest.json on client-staging, re-
# downloaded and verified. An already verified manifest is left alone; one
# that carries a signature that does not verify is refused. -Validate runs the
# checks and the key probe and uploads nothing.
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File helpers\publish_staging_client.ps1
#   powershell -ExecutionPolicy Bypass -File helpers\publish_staging_client.ps1 -Validate
#   powershell -ExecutionPolicy Bypass -File helpers\publish_staging_client.ps1 -ResignLive [-Validate]

param(
    [switch]$Validate,
    [switch]$ResignLive
)

$ErrorActionPreference = 'Stop'

$repo       = Split-Path -Parent $PSScriptRoot
$ghRepo     = 'getvirule/virule-staging-releases'
$prodGhRepo = 'getvirule/virule-client'
$tag        = 'client-staging'
$publicBase = "https://github.com/$ghRepo/releases/download"

$stagingHost = 'virule-api-staging.heath-michaels9441.workers.dev'
$prodHost    = 'api.virule.app'

$clientExe  = Join-Path $repo 'build\Release\x64\staging\virule-client.exe'
$serviceExe = Join-Path $repo 'build\Release\x64\staging\ViruleService.exe'
$versionH  = Join-Path $repo 'src\shared\version.h'
$stageDir  = Join-Path $repo 'build\publish-staging'

function Fail([string]$msg) { throw "STAGING PUBLISH FAILED: $msg" }

. (Join-Path $PSScriptRoot 'canonical_setup.ps1')
# The one hybrid manifest signer (VIRULE\v2_mvp\helpers).
$hybridHelpers = Join-Path (Split-Path -Parent $repo) 'v2_mvp\helpers\hybrid_manifest.ps1'
if (-not (Test-Path -LiteralPath $hybridHelpers)) { Fail "missing $hybridHelpers (the hybrid manifest signer)" }
. $hybridHelpers

if ($ghRepo -eq $prodGhRepo) { Fail 'the staging release repository is the production one' }

function Sha256([string]$path) { (Get-FileHash -Algorithm SHA256 $path).Hash.ToLowerInvariant() }

# Reads the raw bytes and answers whether an ASCII or UTF-16LE occurrence of
# the needle is present. The compiled-in hostnames are the only reliable
# proof of which environment a binary was built for.
function Test-ContainsLiteral([string]$path, [string]$needle) {
    $bytes = [IO.File]::ReadAllBytes($path)
    foreach ($enc in @([Text.Encoding]::ASCII, [Text.Encoding]::Unicode)) {
        $pat = $enc.GetBytes($needle)
        $limit = $bytes.Length - $pat.Length
        for ($i = 0; $i -le $limit; $i++) {
            if ($bytes[$i] -ne $pat[0]) { continue }
            $ok = $true
            for ($j = 1; $j -lt $pat.Length; $j++) {
                if ($bytes[$i + $j] -ne $pat[$j]) { $ok = $false; break }
            }
            if ($ok) { return $true }
        }
    }
    return $false
}

function Require-StagingBuild([string]$path, [string]$label) {
    if (-not (Test-Path $path)) {
        Fail "$label missing: $path. Build it with helpers\build.ps1 -Environment Staging."
    }
    if (-not (Test-ContainsLiteral $path $stagingHost)) {
        Fail ("$label is NOT a staging build: the staging host is not compiled into it. " +
              'Rebuild with helpers\build.ps1 -Environment Staging.')
    }
    if (Test-ContainsLiteral $path $prodHost) {
        Fail "$label carries the PRODUCTION API host. Refusing to publish it as staging."
    }
    # THE PQC TEST FLAVOR NEVER SHIPS (tests\pqc_test_build; src\shared\
    # hybrid_table.hpp): its throwaway test key table carries this marker.
    if (Test-ContainsLiteral $path 'VIRULE-PQC-TEST-HYBRID-KEYS-NEVER-RELEASE') {
        Fail "$label is the PQC TEST build (throwaway test hybrid keys). It is never published."
    }
    Write-Host "OK:   $label is a staging build"
}

function Invoke-Gh([string[]]$GhArgs, [switch]$AllowFail) {
    # PS 5.1: redirecting a native exe's stderr wraps each line in an
    # ErrorRecord and, under $ErrorActionPreference='Stop', turns expected
    # nonzero exits into terminating errors. Neutralize locally.
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = (& gh @GhArgs 2>&1 | ForEach-Object { "$_" }) -join [Environment]::NewLine
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $prev }
    if ($code -ne 0 -and -not $AllowFail) {
        Fail ("gh {0} failed (exit {1}): {2}" -f ($GhArgs -join ' '), $code, $out)
    }
    return @{ Code = $code; Out = $out }
}

function Remove-TempPath([string]$p) {
    # The repo lives under Dropbox: its sync client briefly holds freshly
    # written files, so a one-shot Remove-Item loses the race.
    for ($i = 0; $i -lt 10; $i++) {
        try { Remove-Item $p -Recurse -Force -ErrorAction Stop; return } catch {}
        Start-Sleep -Milliseconds 500
    }
}

function Test-PublicAsset([string]$url, [string]$expectedSha, [string]$label) {
    # A REPLACED asset (manifest.json is replaced on every release) can be
    # served from GitHub's CDN with its previous bytes for a short while after
    # the upload (observed 2026-12-04: the re-download right after the upload
    # returned the old manifest; 20 s later the new one). Wrong bytes are
    # therefore re-read for a bounded propagation window (36 x 5 s, a new connection each round) before the
    # publish fails; the gate itself is unchanged: only the exact bytes pass.
    $h = ''
    for ($round = 1; $round -le 36; $round++) {
        $tmp = Join-Path $stageDir ("verify_" + [IO.Path]::GetRandomFileName())
        for ($i = 1; $i -le 5; $i++) {
            try {
                [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
                Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $tmp -DisableKeepAlive -Headers @{ 'Cache-Control' = 'no-cache'; 'Pragma' = 'no-cache' } | Out-Null
                break
            } catch {
                if ($i -eq 5) { Fail "$label not downloadable from $url ($($_.Exception.Message))" }
                Start-Sleep -Seconds 5
            }
        }
        $h = Sha256 $tmp
        Remove-TempPath $tmp
        if ($h -eq $expectedSha) { break }
        Write-Host "--    $label at $url still serves other bytes (round $round of 36); waiting for propagation"
        Start-Sleep -Seconds 5
    }
    if ($h -ne $expectedSha) { Fail "$url served wrong bytes (got=$h expected=$expectedSha)" }
    Write-Host "OK:   verified $label at $url"
}

# ---- -ResignLive: the live client-staging manifest, signed in place ----
if ($ResignLive) {
    $liveUrl = "$publicBase/$tag/manifest.json"
    $live = Get-ManifestBody $liveUrl -NoBust
    if (-not $live.Ok) { Fail "the live manifest could not be read: $($live.Error)" }
    if ($live.NotFound) { Fail "nothing is published at $liveUrl; publish a staging client instead (-Stage client)" }
    $st = Test-HybridManifestText 'staging' 'client' $live.Text
    if ($st.Status -eq 'verified') {
        Write-Host ("OK:   the live manifest already verifies ({0}, serial {1}); nothing to re-sign" -f $st.Kid, $st.Serial)
        Write-Host ("OK:   manifest signed ({0}, serial {1})" -f $st.Kid, $st.Serial)
        return
    }
    if ($st.Status -ne 'unsigned') { Fail "the live manifest is $($st.Status) ($($st.Reason)); it is never re-signed over. Publish a new staging client (-Stage client)." }
    $f = Read-ClientManifestUnsigned $live.Text ("$publicBase/")
    if (-not $f.Ok) { Fail $f.Error }
    if ($f.Url -ne "$publicBase/$tag/virule-client.exe") { Fail "the live manifest names $($f.Url), not this tag's virule-client.exe" }
    if ($f.HasService -and $f.ServiceUrl -ne "$publicBase/$tag/ViruleService.exe") { Fail "the live manifest names $($f.ServiceUrl), not this tag's ViruleService.exe" }
    Write-Host "OK:   live manifest v$($f.Version) is unsigned and exactly this publisher's form"
    $stagingMarker = { param($p) if (-not (Test-ContainsLiteral $p $stagingHost)) { 'not a staging build' } elseif (Test-ContainsLiteral $p $prodHost) { 'carries the production host' } else { '' } }
    $p = Test-PinnedAsset $f.Url $f.Sha256 $f.Size $stagingMarker
    if ($p -ne '') { Fail "the client the live manifest names does not match its pin: $p" }
    Write-Host "OK:   virule-client.exe matches the live pin (size $($f.Size), sha256 $($f.Sha256.Substring(0, 12))), a staging build"
    if ($f.HasService) {
        $p = Test-PinnedAsset $f.ServiceUrl $f.ServiceSha256 $f.ServiceSize $stagingMarker
        if ($p -ne '') { Fail "the service the live manifest names does not match its pin: $p" }
        Write-Host "OK:   ViruleService.exe matches the live pin (size $($f.ServiceSize), sha256 $($f.ServiceSha256.Substring(0, 12))), a staging build"
    }
    if ($Validate) {
        $kc = Test-HybridSigningKey 'staging'
        if (-not $kc.Ok) { Fail "the staging manifest signing key is not usable (hybrid_sign.mjs check-key): $($kc.Out)" }
        Write-Host "OK:   $($kc.Out)"
        Write-Host "OK:   VALIDATION PASSED. Would append serial and signature (s-manifest-1) to the live manifest and replace manifest.json on $tag; nothing was signed or uploaded." -ForegroundColor Green
        return
    }
    $signedLive = New-HybridSignedManifest 'staging' 'client' $live.Text (Get-ManifestSerial $live.Text)
    if (-not $signedLive.Ok) { Fail ("the live manifest could not be signed: " + $signedLive.Error) }
    New-Item -ItemType Directory -Force $stageDir | Out-Null
    $resignPath = Join-Path $stageDir 'manifest.json'
    [IO.File]::WriteAllText($resignPath, $signedLive.Signed, (New-Object Text.ASCIIEncoding))
    $null = Invoke-Gh @('release', 'upload', $tag, '-R', $ghRepo, $resignPath, '--clobber')
    Test-PublicAsset $liveUrl (Sha256 $resignPath) 'manifest.json'
    $after = Get-ManifestBody $liveUrl -NoBust
    $av = $null
    if ($after.Ok -and -not $after.NotFound) { $av = Test-HybridManifestText 'staging' 'client' $after.Text }
    if ($null -eq $av -or $av.Status -ne 'verified' -or $av.Serial -ne $signedLive.Serial) { Fail 'the re-signed manifest does not read back as the verified manifest just signed' }
    Write-Host ("OK:   manifest signed ({0}, serial {1})" -f $signedLive.Kid, $signedLive.Serial)
    Write-Host 'SUCCESS: the live client-staging manifest is signed in place (client and service unchanged).' -ForegroundColor Green
    return
}

# ---- version (from the client's one version source) ----
$vline = (Get-Content $versionH) -match 'VIRULE_CLIENT_VERSION_STRING\s+"([^"]+)"'
if (-not ($vline -and $vline[0] -match '"([^"]+)"')) { Fail "could not read VIRULE_CLIENT_VERSION_STRING from $versionH" }
$version = $Matches[1]
Write-Host "OK:   client version $version (staging tag $tag)"

# ---- the gate: only STAGING builds are ever published here ----
Require-StagingBuild $clientExe  'virule-client.exe'
Require-StagingBuild $serviceExe 'ViruleService.exe'
# Setup: the canonical signed staging binary only. Throws on any difference.
try { $canonSetup = Get-CanonicalSetup 'Staging' } catch { Fail $_.Exception.Message }
$setupExe = $canonSetup.Path
Require-StagingBuild $setupExe   'Virule-Setup.exe'
Write-Host "OK:   Virule-Setup.exe is the canonical signed staging Setup (v$($canonSetup.Version))"

$clientSha   = Sha256 $clientExe
$clientSize  = (Get-Item $clientExe).Length
$serviceSha  = Sha256 $serviceExe
$serviceSize = (Get-Item $serviceExe).Length
$setupSha    = Sha256 $setupExe
$clientUrl   = "$publicBase/$tag/virule-client.exe"
$serviceUrl  = "$publicBase/$tag/ViruleService.exe"
Write-Host "OK:   client  sha256=$clientSha size=$clientSize"
Write-Host "OK:   service sha256=$serviceSha size=$serviceSize"
Write-Host "OK:   setup   sha256=$setupSha"

New-Item -ItemType Directory -Force $stageDir | Out-Null

# COMPACT JSON on purpose: Setup's parser is the product's exact marker
# scanner ("name":"value" with no whitespace); keep the wire form it reads.
# The client's four fields first; the service fields are additive (the same
# wire form publish.ps1 writes for production).
$manifestPath = Join-Path $stageDir 'manifest.json'
$manifestJson = ('{{"version":"{0}","url":"{1}","sha256":"{2}","size":{3},' +
                 '"service_url":"{4}","service_sha256":"{5}","service_size":{6}}}') -f `
    $version, $clientUrl, $clientSha, $clientSize, $serviceUrl, $serviceSha, $serviceSize

if ($Validate) {
    $kc = Test-HybridSigningKey 'staging'
    if (-not $kc.Ok) { Fail "the staging manifest signing key is not usable (hybrid_sign.mjs check-key): $($kc.Out)" }
    Write-Host "OK:   $($kc.Out)"
    Write-Host "OK:   manifest that would be signed (s-manifest-1) and published: $manifestJson"
    Write-Host ''
    Write-Host 'OK:   VALIDATION PASSED. Nothing was signed or uploaded.' -ForegroundColor Green
    return
}

# THE HYBRID SIGNATURE (header): one past the published serial, verified
# against the public registry by the signer before it writes anything.
$liveSerial = Get-LiveManifestSerial "$publicBase/$tag/manifest.json" -NoBust
if (-not $liveSerial.Ok) { Fail ("the published manifest's serial could not be read, so the new serial has no floor: " + $liveSerial.Error) }
$signedManifest = New-HybridSignedManifest 'staging' 'client' $manifestJson $liveSerial.Serial
if (-not $signedManifest.Ok) { Fail ("the manifest could not be signed: " + $signedManifest.Error) }
[IO.File]::WriteAllText($manifestPath, $signedManifest.Signed, (New-Object Text.ASCIIEncoding))
$manifestSha = Sha256 $manifestPath
Write-Host "OK:   manifest staged: $manifestJson"
Write-Host ("OK:   manifest signed ({0}, serial {1})" -f $signedManifest.Kid, $signedManifest.Serial)

# ---- the fixed staging release ----
$view = Invoke-Gh @('release', 'view', $tag, '-R', $ghRepo) -AllowFail
if ($view.Code -ne 0) {
    Write-Host "--    creating staging release $tag"
    $null = Invoke-Gh @('release', 'create', $tag, '-R', $ghRepo,
        '--title', 'VIRULE Client STAGING', '--prerelease',
        '--notes', ('Staging build of the VIRULE Client (unsigned) with the signed staging Virule-Setup. ' +
                    'It talks ONLY to the VIRULE staging services and installs ONLY ' +
                    'staging Admin packages. This tag is replaced in place on every ' +
                    'staging build; it is not a versioned release and nothing pins its bytes.'))
} else {
    Write-Host "OK:   staging release $tag already exists"
}

# Staging assets are always replaced: nothing in the world pins them.
$null = Invoke-Gh @('release', 'upload', $tag, '-R', $ghRepo, $clientExe, '--clobber')
Write-Host 'OK:   uploaded virule-client.exe'
$null = Invoke-Gh @('release', 'upload', $tag, '-R', $ghRepo, $serviceExe, '--clobber')
Write-Host 'OK:   uploaded ViruleService.exe'
$null = Invoke-Gh @('release', 'upload', $tag, '-R', $ghRepo, $manifestPath, '--clobber')
Write-Host 'OK:   uploaded manifest.json'
$remoteSetupOk = $false
try { $null = Assert-PublishedSetup "$publicBase/$tag/Virule-Setup.exe" 'Staging'; $remoteSetupOk = $true } catch {}
if ($remoteSetupOk) {
    Write-Host 'OK:   Virule-Setup.exe already the canonical staging Setup remotely; not re-uploaded.'
} else {
    $null = Invoke-Gh @('release', 'upload', $tag, '-R', $ghRepo, $setupExe, '--clobber')
    Write-Host 'OK:   uploaded the canonical Virule-Setup.exe'
}

Test-PublicAsset "$publicBase/$tag/virule-client.exe" $clientSha 'virule-client.exe'
Test-PublicAsset "$publicBase/$tag/ViruleService.exe" $serviceSha 'ViruleService.exe'
Test-PublicAsset "$publicBase/$tag/manifest.json" $manifestSha 'manifest.json'
Test-PublicAsset "$publicBase/$tag/Virule-Setup.exe" $setupSha 'Virule-Setup.exe'
try { $null = Assert-PublishedSetup "$publicBase/$tag/Virule-Setup.exe" 'Staging' } catch { Fail $_.Exception.Message }
Write-Host 'OK:   the published Virule-Setup.exe is the canonical signed staging Setup'

Write-Host ''
Write-Host 'SUCCESS: staging client published and verified.' -ForegroundColor Green
Write-Host "  setup    $publicBase/$tag/Virule-Setup.exe"
Write-Host "  client   $clientUrl"
Write-Host "  service  $serviceUrl"
Write-Host "  manifest $publicBase/$tag/manifest.json"
