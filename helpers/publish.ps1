# VIRULE distribution publisher: pushes the CANONICAL signed
# Virule-Setup.exe, the SIGNED virule-client.exe, the SIGNED
# ViruleService.exe and their manifest.json to the versioned GitHub Release
# on getvirule/virule-client.
#
# SETUP IS NEVER BUILT OR SIGNED FOR A RELEASE (owner ruling 2026-10-19):
# the Setup published here is ALWAYS release\setup\production\Virule-Setup.exe,
# verified against its pinned SHA-256 and size and its VIRULE signature
# (helpers\canonical_setup.ps1). A missing, modified or unsigned canonical
# Setup fails the publish; build\Release\x64\Virule-Setup.exe is never read.
# GitHub Releases are the MVP binary distribution source; the LATEST
# release's manifest is the mutable pointer Virule-Setup.exe and the
# installed client follow.
#
# This is the minimum deterministic Phase-1 distribution publisher, NOT the
# full release automation. What it does, in order:
#   1. requires a VALID VIRULE Authenticode signature on every artifact it
#      is about to publish (it never signs anything itself);
#   2. computes the client's and the service's SHA-256 and size;
#   3. generates manifest.json: version / direct asset url / sha256 / size
#      for the client (the fields every Setup and client ever shipped
#      reads), then service_url / service_sha256 / service_size, ADDITIVE
#      fields only Setup and clients from 0.9.0 read (src\client\
#      service_install.hpp). The old fields keep their names and come first;
#   4. creates the release tag v<version> when it does not exist yet;
#   5. uploads virule-client.exe, ViruleService.exe, Virule-Setup.exe and
#      manifest.json - but REFUSES to replace an already-published
#      virule-client.exe or ViruleService.exe whose bytes differ (a
#      published client release is never rewritten; bump
#      VIRULE_CLIENT_VERSION instead);
#   6. re-downloads every asset from its public direct URL and verifies the
#      hash against the local signed artifact;
#   7. fails clearly on any mismatch.
#
# Authentication is the machine's existing `gh` login (org member with repo
# scope); nothing is stored here. GitHub is a HOST, not a trust anchor:
# Setup independently enforces manifest SHA-256 + Authenticode + the VIRULE
# signer identity on what it downloads.
#
# THE MANIFEST IS HYBRID-SIGNED (owner brief 2026-12-03 item 10; VIRULE
# docs/specs/post-quantum-cryptography.md sections 7, 12 and 14 W5). After the
# existing members, manifest.json carries "serial":N and "signature":"vh1..."
# made by VIRULE\v2_mvp\helpers\hybrid_sign.mjs with the PRODUCTION manifest
# key p-manifest-1 (custody VIRULE_SECURITY\pqc-production\, read by that tool
# only, never printed; the tool verifies its output against the public
# registry before anything is written). serial = max(now, the higher of the
# 'latest' manifest's and this tag's manifest's serial + 1); a manifest that
# cannot be read refuses (absent or unsigned = 0). This publisher never writes
# an unsigned manifest: a refused signature stops it before any upload. A
# Client or Desktop built from that source refuses an unsigned, wrongly signed
# or lower-serial manifest; the permanent Setups and older Clients read the
# same members as before. -Validate proves the key (a probe; no manifest
# signature is minted). The coupling gates (production readiness, the signed
# live Admin manifest) are release_promote.ps1's, before this runs.
#
# -ResignLive: THE LIVE POINTER, SIGNED IN PLACE (spec section 12, the
# production order Worker -> live pointers -> Client -> Desktop; what
# release_promote.ps1's [pointers] step runs before a Desktop built from the
# hybrid source ships while the live Client manifest is unsigned). Nothing is
# built, signed with Authenticode or uploaded but manifest.json: the manifest
# the 'latest' pointer serves must be unsigned, byte for byte this
# publisher's own form and the same bytes as its own tag's manifest.json; the
# client and service it names are downloaded and must match its size and
# SHA-256 pins and carry the VIRULE signature; then the SAME bytes plus
# "serial" and "signature" (p-manifest-1) replace manifest.json on that tag,
# and the tag asset and the 'latest' pointer are re-read and verified. An
# already verified manifest is left alone; one carrying a signature that does
# not verify is refused. -Validate runs the checks and the key probe and
# uploads nothing.
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File helpers\publish.ps1            # publish
#   powershell -ExecutionPolicy Bypass -File helpers\publish.ps1 -Validate  # checks only
#   powershell -ExecutionPolicy Bypass -File helpers\publish.ps1 -ResignLive [-Validate]

param(
    [switch]$Validate,
    [switch]$ResignLive
)

$ErrorActionPreference = 'Stop'

$repo       = Split-Path -Parent $PSScriptRoot
$ghRepo     = 'getvirule/virule-client'
$publicBase = "https://github.com/$ghRepo/releases/download"
$expectedSubject = 'CN=Heath Michaels'

$clientExe  = Join-Path $repo 'build\Release\x64\virule-client.exe'
$serviceExe = Join-Path $repo 'build\Release\x64\ViruleService.exe'
$versionH   = Join-Path $repo 'src\shared\version.h'
$stageDir  = Join-Path $repo 'build\publish'

function Fail([string]$msg) { throw "PUBLISH FAILED: $msg" }

. (Join-Path $PSScriptRoot 'canonical_setup.ps1')
# The one hybrid manifest signer (VIRULE\v2_mvp\helpers).
$hybridHelpers = Join-Path (Split-Path -Parent $repo) 'v2_mvp\helpers\hybrid_manifest.ps1'
if (-not (Test-Path -LiteralPath $hybridHelpers)) { Fail "missing $hybridHelpers (the hybrid manifest signer)" }
. $hybridHelpers

function Require-Signed([string]$path, [string]$label) {
    if (-not (Test-Path $path)) { Fail "$label missing: $path" }
    # THE PQC TEST FLAVOR NEVER SHIPS (tests\pqc_test_build; src\shared\
    # hybrid_table.hpp): its throwaway test key table carries this marker (a
    # production build cannot even compile it, VIRULE_ENV_STAGING only).
    $marker = [Text.Encoding]::ASCII.GetBytes('VIRULE-PQC-TEST-HYBRID-KEYS-NEVER-RELEASE')
    $bytes = [IO.File]::ReadAllBytes($path)
    for ($i = 0; $i -le $bytes.Length - $marker.Length; $i++) {
        if ($bytes[$i] -ne $marker[0]) { continue }
        $hit = $true
        for ($j = 1; $j -lt $marker.Length; $j++) { if ($bytes[$i + $j] -ne $marker[$j]) { $hit = $false; break } }
        if ($hit) { Fail "$label is the PQC TEST build (throwaway test hybrid keys). It is never published." }
    }
    $sig = Get-AuthenticodeSignature $path
    if ($sig.Status -ne 'Valid') { Fail "$label is not validly signed (status: $($sig.Status)). Sign it first; this tool never publishes unsigned binaries." }
    if ($sig.SignerCertificate.Subject -notlike "*$expectedSubject*") {
        Fail "$label signer is not the VIRULE identity: $($sig.SignerCertificate.Subject)"
    }
    Write-Host "OK:   $label signed ($($sig.SignerCertificate.Subject))"
}

function Sha256([string]$path) { (Get-FileHash -Algorithm SHA256 $path).Hash.ToLowerInvariant() }

function Invoke-Gh([string[]]$GhArgs, [switch]$AllowFail) {
    # PS 5.1: redirecting a native exe's stderr wraps each line in an
    # ErrorRecord and, under $ErrorActionPreference='Stop', turns expected
    # nonzero exits into terminating errors. Neutralize locally and
    # stringify.
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = (& gh @GhArgs 2>&1 | ForEach-Object { "$_" }) -join "`n"
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $prev }
    if ($code -ne 0 -and -not $AllowFail) {
        Fail ("gh {0} failed (exit {1}):`n{2}" -f ($GhArgs -join ' '), $code, $out)
    }
    return @{ Code = $code; Out = $out }
}

# Downloads one published release asset to a temp file; $null when the
# asset does not exist on the release.
function Remove-TempDir([string]$dir) {
    # The repo lives under Dropbox: its sync client briefly holds freshly
    # written files, so a one-shot Remove-Item loses the race. Bounded
    # retries; a stubborn leftover under build\publish is never a reason
    # to fail a publish that already verified.
    for ($i = 0; $i -lt 10; $i++) {
        try { Remove-Item $dir -Recurse -Force -ErrorAction Stop; return } catch {}
        Start-Sleep -Milliseconds 500
    }
    Write-Host "--    note: temp dir left behind (Dropbox lock): $dir"
}

function Get-RemoteAssetHash([string]$tag, [string]$asset) {
    $tmpDir = Join-Path $stageDir ("remote_" + [IO.Path]::GetRandomFileName())
    New-Item -ItemType Directory -Force $tmpDir | Out-Null
    $r = Invoke-Gh @('release', 'download', $tag, '-R', $ghRepo, '--pattern', $asset, '--dir', $tmpDir) -AllowFail
    $file = Join-Path $tmpDir $asset
    if ($r.Code -ne 0 -or -not (Test-Path $file)) {
        Remove-TempDir $tmpDir
        if ($r.Code -ne 0 -and $r.Out -notmatch 'no assets|not found|release not found') {
            Fail "could not probe remote asset ${asset}:`n$($r.Out)"
        }
        return $null
    }
    $h = Sha256 $file
    Remove-TempDir $tmpDir
    return $h
}

# Verifies what the world actually downloads: the PUBLIC direct asset URL.
function Verify-PublicAsset([string]$url, [string]$expectedSha, [string]$label) {
    # A REPLACED asset (a re-signed manifest.json, -ResignLive) can be served
    # from GitHub's CDN with its previous bytes for a short while after the
    # upload (observed on staging 2026-12-04). Wrong bytes are re-read for a
    # bounded propagation window (36 x 5 s, a new connection each round) before the publish fails; only the
    # exact bytes ever pass.
    $h = ''
    for ($round = 1; $round -le 36; $round++) {
        $tmp = Join-Path $stageDir ("verify_" + [IO.Path]::GetRandomFileName())
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $tmp -DisableKeepAlive -Headers @{ 'Cache-Control' = 'no-cache'; 'Pragma' = 'no-cache' } | Out-Null
        } catch {
            Fail "$label not downloadable from $url ($($_.Exception.Message))"
        }
        $h = Sha256 $tmp
        Remove-TempDir $tmp
        if ($h -eq $expectedSha) { break }
        Write-Host "--    $label at $url still serves other bytes (round $round of 36); waiting for propagation"
        Start-Sleep -Seconds 5
    }
    if ($h -ne $expectedSha) { Fail "$url served wrong bytes (got=$h expected=$expectedSha)" }
    Write-Host "OK:   verified $label at $url"
}

# ---- -ResignLive: the live 'latest' manifest, signed in place ----
if ($ResignLive) {
    $pointerUrl = "https://github.com/$ghRepo/releases/latest/download/manifest.json"
    $live = Get-ManifestBody $pointerUrl -NoBust
    if (-not $live.Ok) { Fail "the live manifest could not be read: $($live.Error)" }
    if ($live.NotFound) { Fail "nothing is published at $pointerUrl" }
    $st = Test-HybridManifestText 'production' 'client' $live.Text
    if ($st.Status -eq 'verified') {
        Write-Host ("OK:   the live manifest already verifies ({0}, serial {1}); nothing to re-sign" -f $st.Kid, $st.Serial)
        Write-Host ("OK:   manifest signed ({0}, serial {1})" -f $st.Kid, $st.Serial)
        return
    }
    if ($st.Status -ne 'unsigned') { Fail "the live manifest is $($st.Status) ($($st.Reason)); it is never re-signed over. Inspect production." }
    $f = Read-ClientManifestUnsigned $live.Text ("$publicBase/")
    if (-not $f.Ok) { Fail $f.Error }
    $liveTag = "v$($f.Version)"
    if ($f.Url -ne "$publicBase/$liveTag/virule-client.exe") { Fail "the live manifest names $($f.Url), not $liveTag's virule-client.exe" }
    if ($f.HasService -and $f.ServiceUrl -ne "$publicBase/$liveTag/ViruleService.exe") { Fail "the live manifest names $($f.ServiceUrl), not $liveTag's ViruleService.exe" }
    $tagUrl = "$publicBase/$liveTag/manifest.json"
    $tagBody = Get-ManifestBody $tagUrl -NoBust
    if (-not $tagBody.Ok -or $tagBody.NotFound -or $tagBody.Text -cne $live.Text) { Fail "$tagUrl is not the manifest 'latest' serves; the pointer is not this tag (or GitHub is still moving it)" }
    Write-Host "OK:   live manifest v$($f.Version) ($liveTag) is unsigned, exactly this publisher's form, and its tag's own manifest.json"
    $viruleSigner = { param($p) $s = Get-AuthenticodeSignature $p; if ($s.Status -ne 'Valid') { "not validly signed ($($s.Status))" } elseif ($s.SignerCertificate.Subject -notlike "*$expectedSubject*") { "signer is not the VIRULE identity: $($s.SignerCertificate.Subject)" } else { '' } }
    $p = Test-PinnedAsset $f.Url $f.Sha256 $f.Size $viruleSigner
    if ($p -ne '') { Fail "the client the live manifest names does not match its pin: $p" }
    Write-Host "OK:   virule-client.exe matches the live pin (size $($f.Size), sha256 $($f.Sha256.Substring(0, 12))) and carries the VIRULE signature"
    if ($f.HasService) {
        $p = Test-PinnedAsset $f.ServiceUrl $f.ServiceSha256 $f.ServiceSize $viruleSigner
        if ($p -ne '') { Fail "the service the live manifest names does not match its pin: $p" }
        Write-Host "OK:   ViruleService.exe matches the live pin (size $($f.ServiceSize), sha256 $($f.ServiceSha256.Substring(0, 12))) and carries the VIRULE signature"
    }
    if ($Validate) {
        $kc = Test-HybridSigningKey 'production'
        if (-not $kc.Ok) { Fail "the production manifest signing key is not usable (hybrid_sign.mjs check-key): $($kc.Out)" }
        Write-Host "OK:   $($kc.Out)"
        Write-Host "OK:   VALIDATION PASSED. Would append serial and signature (p-manifest-1) to the live manifest and replace manifest.json on $liveTag; nothing was signed or uploaded." -ForegroundColor Green
        return
    }
    $signedLive = New-HybridSignedManifest 'production' 'client' $live.Text (Get-ManifestSerial $live.Text)
    if (-not $signedLive.Ok) { Fail ("the live manifest could not be signed; nothing was uploaded: " + $signedLive.Error) }
    New-Item -ItemType Directory -Force $stageDir | Out-Null
    $resignPath = Join-Path $stageDir 'manifest.json'
    [IO.File]::WriteAllText($resignPath, $signedLive.Signed, (New-Object Text.ASCIIEncoding))
    $resignSha = Sha256 $resignPath
    $null = Invoke-Gh @('release', 'upload', $liveTag, '-R', $ghRepo, $resignPath, '--clobber')
    Verify-PublicAsset $tagUrl $resignSha 'manifest.json'
    $pointerOk = $false
    for ($attempt = 1; $attempt -le 12 -and -not $pointerOk; $attempt++) {
        $pb = Get-ManifestBody $pointerUrl -NoBust
        if ($pb.Ok -and -not $pb.NotFound -and $pb.Text -ceq $signedLive.Signed) { $pointerOk = $true; break }
        Write-Host ("--    latest manifest pointer not yet the re-signed manifest (attempt {0}/12); waiting 10 s" -f $attempt)
        Start-Sleep -Seconds 10
    }
    if (-not $pointerOk) { Fail "$pointerUrl never served the re-signed manifest after 12 attempts (the tag asset is re-signed and verified)" }
    $av = Test-HybridManifestText 'production' 'client' $signedLive.Signed
    if ($av.Status -ne 'verified' -or $av.Serial -ne $signedLive.Serial) { Fail 'the re-signed manifest does not verify' }
    Write-Host ("OK:   manifest signed ({0}, serial {1})" -f $signedLive.Kid, $signedLive.Serial)
    Write-Host "SUCCESS: the live client manifest ($liveTag) is signed in place (client, service and Setup unchanged)." -ForegroundColor Green
    return
}

# ---- version (from the client's one version source) ----
$vline = (Get-Content $versionH) -match 'VIRULE_CLIENT_VERSION_STRING\s+"([^"]+)"'
if (-not ($vline -and $vline[0] -match '"([^"]+)"')) { Fail "could not read VIRULE_CLIENT_VERSION_STRING from $versionH" }
$version = $Matches[1]
$tag = "v$version"
Write-Host "OK:   client version $version (release tag $tag)"

# ---- gate: only signed artifacts are ever published ----
Require-Signed $clientExe  'virule-client.exe'
Require-Signed $serviceExe 'ViruleService.exe'
# Setup: the canonical binary only (pinned bytes, VIRULE signature, the
# production release repository compiled in). Throws on any difference.
try { $canonSetup = Get-CanonicalSetup 'Production' } catch { Fail $_.Exception.Message }
$setupExe = $canonSetup.Path
Write-Host "OK:   Virule-Setup.exe is the canonical production Setup (v$($canonSetup.Version))"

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

# ---- the manifest: the one mutable pointer ----
# COMPACT JSON on purpose: Setup's parser is the product's exact marker
# scanner ("name":"value" with no whitespace); keep the wire form it reads.
# The client's four fields keep their names and come FIRST (every Setup and
# client ever shipped reads exactly those); the service fields are additive.
$manifestPath = Join-Path $stageDir 'manifest.json'
$manifestJson = ('{{"version":"{0}","url":"{1}","sha256":"{2}","size":{3},' +
                 '"service_url":"{4}","service_sha256":"{5}","service_size":{6}}}') -f `
    $version, $clientUrl, $clientSha, $clientSize, $serviceUrl, $serviceSha, $serviceSize

if ($Validate) {
    $kc = Test-HybridSigningKey 'production'
    if (-not $kc.Ok) { Fail "the production manifest signing key is not usable (hybrid_sign.mjs check-key): $($kc.Out)" }
    Write-Host "OK:   $($kc.Out)"
    Write-Host "OK:   manifest that would be signed (p-manifest-1) and published: $manifestJson"
    Write-Host ''
    Write-Host 'OK:   VALIDATION PASSED. Nothing was signed or uploaded.' -ForegroundColor Green
    return
}

# THE HYBRID SIGNATURE (header): above both the pointer Clients follow and this
# tag's own manifest (a re-run of the same version), verified against the
# public registry by the signer before it writes anything.
$floor = [long]0
foreach ($u in @("https://github.com/$ghRepo/releases/latest/download/manifest.json", "$publicBase/$tag/manifest.json")) {
    $ls = Get-LiveManifestSerial $u -NoBust
    if (-not $ls.Ok) { Fail ("a published manifest's serial could not be read, so the new serial has no floor: " + $ls.Error) }
    if ($ls.Serial -gt $floor) { $floor = $ls.Serial }
}
$signedManifest = New-HybridSignedManifest 'production' 'client' $manifestJson $floor
if (-not $signedManifest.Ok) { Fail ("the manifest could not be signed; nothing was uploaded: " + $signedManifest.Error) }
[IO.File]::WriteAllText($manifestPath, $signedManifest.Signed, (New-Object Text.ASCIIEncoding))
$manifestSha = Sha256 $manifestPath
Write-Host "OK:   manifest staged: $manifestJson"
Write-Host ("OK:   manifest signed ({0}, serial {1})" -f $signedManifest.Kid, $signedManifest.Serial)

# ---- the release (created once; publishing to it moves 'latest') ----
$view = Invoke-Gh @('release', 'view', $tag, '-R', $ghRepo) -AllowFail
if ($view.Code -ne 0) {
    Write-Host "--    creating release $tag"
    $null = Invoke-Gh @('release', 'create', $tag, '-R', $ghRepo,
        '--title', "VIRULE Client $version", '--latest',
        '--notes', "VIRULE Client $version. Virule-Setup.exe installs the client release this release's manifest.json describes (VIRULE Core Services and VIRULE Service), after verifying each SHA-256, Authenticode signature, and signer identity.")
} else {
    Write-Host "OK:   release $tag already exists"
}

# ---- 1. the IMMUTABLE versioned client ----
$remoteClient = Get-RemoteAssetHash $tag 'virule-client.exe'
if ($null -eq $remoteClient) {
    $null = Invoke-Gh @('release', 'upload', $tag, '-R', $ghRepo, $clientExe)
    Write-Host 'OK:   uploaded virule-client.exe'
} elseif ($remoteClient -eq $clientSha) {
    Write-Host 'OK:   virule-client.exe already published with identical bytes; leaving it.'
} else {
    Fail ("IMMUTABILITY VIOLATION: $tag already carries a virule-client.exe with DIFFERENT bytes " +
          "(remote=$remoteClient local=$clientSha). Bump VIRULE_CLIENT_VERSION and rebuild; " +
          'a published client version is never rewritten.')
}

# ---- 1b. the IMMUTABLE versioned service (before the manifest that names it)
$remoteService = Get-RemoteAssetHash $tag 'ViruleService.exe'
if ($null -eq $remoteService) {
    $null = Invoke-Gh @('release', 'upload', $tag, '-R', $ghRepo, $serviceExe)
    Write-Host 'OK:   uploaded ViruleService.exe'
} elseif ($remoteService -eq $serviceSha) {
    Write-Host 'OK:   ViruleService.exe already published with identical bytes; leaving it.'
} else {
    Fail ("IMMUTABILITY VIOLATION: $tag already carries a ViruleService.exe with DIFFERENT bytes " +
          "(remote=$remoteService local=$serviceSha). Bump VIRULE_CLIENT_VERSION and rebuild; " +
          'a published client release is never rewritten.')
}

# ---- 2. the manifest (mutable pointer; safe to replace) ----
$null = Invoke-Gh @('release', 'upload', $tag, '-R', $ghRepo, $manifestPath, '--clobber')
Write-Host 'OK:   uploaded manifest.json'

# ---- 3. Virule-Setup.exe (replaced when its bytes changed) ----
$remoteSetup = Get-RemoteAssetHash $tag 'Virule-Setup.exe'
if ($remoteSetup -eq $setupSha) {
    Write-Host 'OK:   Virule-Setup.exe unchanged remotely; not re-uploaded.'
} else {
    $null = Invoke-Gh @('release', 'upload', $tag, '-R', $ghRepo, $setupExe, '--clobber')
    Write-Host 'OK:   uploaded Virule-Setup.exe'
}

# ---- 4. verify what the world will actually download ----
Verify-PublicAsset "$publicBase/$tag/virule-client.exe" $clientSha 'virule-client.exe'
Verify-PublicAsset "$publicBase/$tag/ViruleService.exe" $serviceSha 'ViruleService.exe'
Verify-PublicAsset "$publicBase/$tag/manifest.json" $manifestSha 'manifest.json'
Verify-PublicAsset "$publicBase/$tag/Virule-Setup.exe" $setupSha 'Virule-Setup.exe'
try { $null = Assert-PublishedSetup "$publicBase/$tag/Virule-Setup.exe" 'Production' } catch { Fail $_.Exception.Message }
Write-Host 'OK:   the published Virule-Setup.exe is the canonical signed Setup'
# The pointer Setup actually follows: the LATEST release's manifest. GitHub
# moves 'latest' eventually, not atomically: twice on 2026-09-16 the pointer
# still served the previous release for about a minute after the versioned
# assets above had been byte-verified, and a single read failed the whole
# publish after everything was already live. Bounded retries (12 x 10 s)
# absorb that propagation; a pointer that never converges still fails.
$pointerUrl = "https://github.com/$ghRepo/releases/latest/download/manifest.json"
$pointerOk = $false
for ($attempt = 1; $attempt -le 12 -and -not $pointerOk; $attempt++) {
    $tmpPtr = Join-Path $stageDir ("verify_" + [IO.Path]::GetRandomFileName())
    $got = ''
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -UseBasicParsing -Uri ($pointerUrl + '?t=' + [guid]::NewGuid().ToString('N')) -OutFile $tmpPtr | Out-Null
        $got = Sha256 $tmpPtr
    } catch { $got = '' }
    Remove-TempDir $tmpPtr
    if ($got -eq $manifestSha) { $pointerOk = $true; break }
    Write-Host ("--    latest manifest pointer not yet the new release (attempt {0}/12); waiting 10 s" -f $attempt)
    Start-Sleep -Seconds 10
}
if (-not $pointerOk) { Fail "$pointerUrl never served the new manifest (expected=$manifestSha) after 12 attempts" }
Write-Host "OK:   verified latest manifest pointer at $pointerUrl"

Write-Host ''
Write-Host 'SUCCESS: GitHub release published and verified.' -ForegroundColor Green
Write-Host "  setup    $publicBase/$tag/Virule-Setup.exe"
Write-Host "  client   $clientUrl"
Write-Host "  service  $serviceUrl"
Write-Host "  manifest $publicBase/$tag/manifest.json"
Write-Host "  pointer  https://github.com/$ghRepo/releases/latest/download/manifest.json"
