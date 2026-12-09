@echo off
rem Builds the launcher's live harness (x64, cl): the VIRULE Client's real
rem launcher, transfer driver, evidence delivery and machine proofs in one
rem test process (tests\launcher\launcher_harness.cpp). Driven by
rem ..\..\VIRULE_BACKEND\tools\launcher_lifecycle_staging_e2e.mjs,
rem evaluator_workflow_staging_e2e.mjs and evaluation_launch_staging_e2e.mjs,
rem which run it in a redirected LOCALAPPDATA against LIVE STAGING. A STAGING
rem build (VIRULE_ENV_STAGING): it verifies VIRULE's hybrid evaluation
rem documents under the staging table, as a staging Client does.
rem The harness links the malware scanner (through transfers.hpp), so it is
rem built OUTSIDE the repository by default, in a disposable folder that ships
rem nothing (as tests\eval_hybrid\run_tests.bat does).
rem Usage: tests\launcher\build.bat [outdir]   (default %TEMP%\virule-tests\launcher)
setlocal
set "VCVARS=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS%" ( echo vcvars64.bat not found: %VCVARS% & exit /b 1 )
call "%VCVARS%" >nul 2>&1
set "HERE=%~dp0"
set "ROOT=%HERE%..\.."
set "OUT=%~1"
if "%OUT%"=="" set "OUT=%TEMP%\virule-tests\launcher"
if not exist "%OUT%" mkdir "%OUT%"
rem shared\http_client.hpp runs over the hybrid transport (libcurl + OpenSSL 3.5);
rem shared\machine_pq.hpp and the hybrid table use the same OpenSSL.
set "PQC=%ROOT%\third_party\pqc_native\installed\x64\x64-windows-static"
if not exist "%PQC%\lib\libcurl.lib" ( echo pqc_native not built: run third_party\pqc_native\build.ps1 & exit /b 1 )
cl /nologo /std:c++20 /EHsc /W4 /MT /DUNICODE /D_UNICODE /D_CRT_SECURE_NO_WARNINGS /DVIRULE_ENV_STAGING /DCURL_STATICLIB /I"%ROOT%\src" /I"%ROOT%\third_party" /I"%ROOT%\third_party\virule_core\include" /I"%PQC%\include" "%HERE%launcher_harness.cpp" "%ROOT%\third_party\miniz\miniz.c" "%ROOT%\third_party\virule_core\time.cpp" "%ROOT%\third_party\virule_core\net\hybrid_https.cpp" /Fo"%OUT%\\" /Fe"%OUT%\launcher_harness.exe" /link /LIBPATH:"%PQC%\lib" libcurl.lib libssl.lib libcrypto.lib libzs.lib crypt32.lib ws2_32.lib advapi32.lib user32.lib bcrypt.lib secur32.lib iphlpapi.lib winhttp.lib || exit /b 1
echo built %OUT%\launcher_harness.exe
exit /b 0
