# THE PQC TEST FLAVOR: a NON-SHIPPING Client and Service whose hybrid key
# table is a throwaway TEST table (src\shared\hybrid_table.hpp,
# VIRULE_TEST_HYBRID_KEYS, staging only; the orchestrator's direction of
# 2026-12-03, M2), so the regression harnesses in tools\ can serve release
# manifests they sign themselves (v2_mvp\helpers\hybrid_sign.mjs with
# --key/--registry/--test-urls loopback; tools\pqc_test_sign.mjs).
#
#   powershell -ExecutionPolicy Bypass -File tests\pqc_test_build\build.ps1 [-Stage all|client|service] [-NewKeys]
#
# Output: build\Release\x64\pqc-test\{virule-client.exe, ViruleService.exe}
# (objects in build\obj\<project>\x64\pqc-test\). No release engine,
# packager or publisher reads that leaf (they read build\Release\x64\ and
# build\Release\x64\staging\ only), and every publisher refuses a binary that
# carries the test table's marker besides. Never signed, never published.
# The test keys live in build\pqc-test-gen\ (git-ignored), generated once by
# make_test_keys.mjs and kept until -NewKeys.

param(
    [ValidateSet('all', 'client', 'service')]
    [string]$Stage = 'all',
    [switch]$NewKeys
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$gen = Join-Path $repo 'build\pqc-test-gen'
$leaf = Join-Path $repo 'build\Release\x64\pqc-test'
$marker = 'VIRULE-PQC-TEST-HYBRID-KEYS-NEVER-RELEASE'

$keyArgs = @((Join-Path $PSScriptRoot 'make_test_keys.mjs'), $gen)
if ($NewKeys) { $keyArgs += '--force' }
& node @keyArgs
if ($LASTEXITCODE -ne 0) { throw 'test key generation failed' }

$msbuild = @(
    'C:\Program Files\Microsoft Visual Studio\18\Community\MSBuild\Current\Bin\amd64\MSBuild.exe',
    'C:\Program Files\Microsoft Visual Studio\18\Community\MSBuild\Current\Bin\MSBuild.exe'
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $msbuild) { throw 'MSBuild.exe not found' }

# Dropbox briefly holds fresh files (MSB6003 / C1041): retried, as helpers\build.ps1 does.
function Invoke-Build([string]$project, [string]$label) {
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        $out = & $msbuild (Join-Path $repo $project) '/p:Configuration=Release' '/p:Platform=x64' "/p:SolutionDir=$repo\" `
            '/p:VIRULE_ENV=Staging' '/p:VIRULE_PQC_TEST=1' '/nologo' '/v:minimal' 2>&1 | ForEach-Object { Write-Host "$_"; "$_" }
        if ($LASTEXITCODE -eq 0) { return }
        $text = $out -join [Environment]::NewLine
        $transient = ($text -match 'user-mapped section open') -or ($text -match 'C1041') -or ($text -match 'being used by another process')
        if (-not $transient -or $attempt -eq 3) { throw "$label failed" }
        Start-Sleep -Seconds 10
    }
}

function Test-Marker([string]$path) {
    $pat = [Text.Encoding]::ASCII.GetBytes($marker)
    $bytes = [IO.File]::ReadAllBytes($path)
    for ($i = 0; $i -le $bytes.Length - $pat.Length; $i++) {
        if ($bytes[$i] -ne $pat[0]) { continue }
        $hit = $true
        for ($j = 1; $j -lt $pat.Length; $j++) { if ($bytes[$i + $j] -ne $pat[$j]) { $hit = $false; break } }
        if ($hit) { return $true }
    }
    return $false
}

if ($Stage -eq 'all' -or $Stage -eq 'client') {
    Invoke-Build 'client\virule_client.vcxproj' 'PQC test client build'
    $exe = Join-Path $leaf 'virule-client.exe'
    if (-not (Test-Path $exe)) { throw "no client in $leaf" }
    if (-not (Test-Marker $exe)) { throw "the PQC test client does not carry the test-key marker: $exe" }
    Write-Host "OK:   $exe (test hybrid keys; never published)"
}
if ($Stage -eq 'all' -or $Stage -eq 'service') {
    Invoke-Build 'service\virule_service.vcxproj' 'PQC test service build'
    $svc = Join-Path $leaf 'ViruleService.exe'
    if (-not (Test-Path $svc)) { throw "no service in $leaf" }
    Write-Host "OK:   $svc"
}
