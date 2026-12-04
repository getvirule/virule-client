# =============================================================================
# VIRULE native post-quantum dependencies: OpenSSL 3.5 LTS + libcurl (OpenSSL
# backend), static libraries with the static CRT (/MT), for Win32 and x64.
#
# Owner assignment 2026-12-03 "VIRULE: Post-Quantum Cryptography
# Implementation", item 3 (OpenSSL 3.5 LTS) and item 5 (libcurl with OpenSSL
# 3.5 LTS). The versions are PINNED in vcpkg.json (overrides plus the builtin
# baseline); this script only reproduces them. Never edit installed\ by hand.
#
# Why vcpkg: it is the Visual Studio-bundled package manager already on this
# machine, it fetches its own Perl, NASM and CMake (none of which the build
# machine carries), and it builds the upstream sources at pinned versions with
# the static-CRT triplets every VIRULE native target uses (Directory.Build.
# targets rewrites the whole tree to /MT).
#
# Where things go:
#   installed\<platform>\<triplet>\{include,lib}   the outputs the projects link
#                                                   (git-ignored; reproducible)
#   %TEMP%\virule-pqc-native\                       build trees, packages and
#                                                   downloads, outside Dropbox
#                                                   (Dropbox locks build trees)
#
# Idempotent: a stamp over the pinned inputs makes a second run a no-op, so the
# release engines can call it before every build.
#
# Usage:  powershell -ExecutionPolicy Bypass -File third_party\pqc_native\build.ps1 [-Force]
# =============================================================================
[CmdletBinding()]
param([switch]$Force)

$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$vcpkg = 'C:\Program Files\Microsoft Visual Studio\18\Community\VC\vcpkg\vcpkg.exe'
if (-not (Test-Path -LiteralPath $vcpkg)) { throw "vcpkg not found at $vcpkg (Visual Studio 18 Community)" }

$ExpectedOpenSsl = '3.5.10'
$ExpectedCurl = '8.23.0'
$Platforms = @(
    @{ Name = 'Win32'; Triplet = 'x86-windows-static' },
    @{ Name = 'x64';   Triplet = 'x64-windows-static' }
)

function Get-InputStamp {
    $parts = foreach ($f in @('vcpkg.json', 'build.ps1')) {
        (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $here $f)).Hash
    }
    return ($parts -join '|')
}

function Test-Outputs([string]$root, [string]$triplet) {
    $inc = Join-Path $root "$triplet\include"
    $lib = Join-Path $root "$triplet\lib"
    foreach ($p in @("$lib\libcrypto.lib", "$lib\libssl.lib", "$lib\libcurl.lib",
                     "$inc\openssl\opensslv.h", "$inc\curl\curl.h")) {
        if (-not (Test-Path -LiteralPath $p)) { return "missing $p" }
    }
    $v = Get-Content -LiteralPath "$inc\openssl\opensslv.h" -Raw
    if ($v -notmatch ('#\s*define\s+OPENSSL_VERSION_STR\s+"' + [regex]::Escape($ExpectedOpenSsl) + '"')) {
        return "OpenSSL is not $ExpectedOpenSsl in $inc"
    }
    $c = Get-Content -LiteralPath "$inc\curl\curlver.h" -Raw
    if ($c -notmatch ('#define\s+LIBCURL_VERSION\s+"' + [regex]::Escape($ExpectedCurl))) {
        return "libcurl is not $ExpectedCurl in $inc"
    }
    return ''
}

$installed = Join-Path $here 'installed'
$stampFile = Join-Path $installed '.virule-stamp'
$want = Get-InputStamp
if (-not $Force -and (Test-Path -LiteralPath $stampFile) -and
    ((Get-Content -LiteralPath $stampFile -Raw).Trim() -eq $want)) {
    $bad = foreach ($p in $Platforms) { Test-Outputs (Join-Path $installed $p.Name) $p.Triplet }
    if (-not ($bad | Where-Object { $_ })) {
        Write-Host "pqc_native: OpenSSL $ExpectedOpenSsl + libcurl $ExpectedCurl already built (stamp matches)"
        exit 0
    }
}

$work = Join-Path $env:TEMP 'virule-pqc-native'
New-Item -ItemType Directory -Force -Path $work | Out-Null
foreach ($p in $Platforms) {
    $root = Join-Path $installed $p.Name
    Write-Host "pqc_native: building $($p.Triplet) into $root"
    & $vcpkg install --triplet $p.Triplet --host-triplet x64-windows-static `
        "--x-manifest-root=$here" "--x-install-root=$root" `
        "--x-buildtrees-root=$work\bt" "--x-packages-root=$work\pk" "--downloads-root=$work\dl" `
        --clean-after-build
    if ($LASTEXITCODE -ne 0) { throw "vcpkg install failed for $($p.Triplet) (exit $LASTEXITCODE)" }
    $why = Test-Outputs $root $p.Triplet
    if ($why) { throw "pqc_native: $why" }
}
Set-Content -LiteralPath $stampFile -Value $want -Encoding ascii
Write-Host "pqc_native: OpenSSL $ExpectedOpenSsl + libcurl $ExpectedCurl built for Win32 and x64"
