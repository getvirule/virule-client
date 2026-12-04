@echo off
rem Builds and runs the evaluation evidence delivery harness (x64, cl), then the
rem sandboxed end-to-end delivery run (tools\evidence_queue_test.mjs).
rem Usage: tests\evidence\run_tests.bat   (from anywhere)
rem Needs no resident client, never touches port 47612 or the real
rem %LOCALAPPDATA%\VIRULE (the helper modes refuse an unredirected profile).
setlocal
set "VCVARS=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS%" ( echo vcvars64.bat not found: %VCVARS% & exit /b 1 )
call "%VCVARS%" >nul 2>&1
set "HERE=%~dp0"
set "ROOT=%HERE%..\.."
set "OUT=%ROOT%\build\tests\evidence"
if not exist "%OUT%" mkdir "%OUT%"
rem shared\http_client.hpp runs over the hybrid transport (libcurl + OpenSSL 3.5).
set "PQC=%ROOT%\third_party\pqc_native\installed\x64\x64-windows-static"
if not exist "%PQC%\lib\libcurl.lib" ( echo pqc_native not built: run third_party\pqc_native\build.ps1 & exit /b 1 )
cl /nologo /std:c++20 /EHsc /W4 /MT /DUNICODE /D_UNICODE /DCURL_STATICLIB /I"%ROOT%\src" /I"%ROOT%\third_party\virule_core\include" /I"%PQC%\include" "%HERE%evidence_tests.cpp" "%ROOT%\third_party\virule_core\time.cpp" "%ROOT%\third_party\virule_core\net\hybrid_https.cpp" /Fo"%OUT%\\" /Fe"%OUT%\evidence_tests.exe" /link /LIBPATH:"%PQC%\lib" libcurl.lib libssl.lib libcrypto.lib libzs.lib crypt32.lib ws2_32.lib advapi32.lib user32.lib bcrypt.lib secur32.lib iphlpapi.lib winhttp.lib || exit /b 1
"%OUT%\evidence_tests.exe" || exit /b 1
node "%ROOT%\tools\evidence_queue_test.mjs" "%OUT%\evidence_tests.exe"
exit /b %ERRORLEVEL%
