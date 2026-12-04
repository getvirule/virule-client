@echo off
rem Builds and runs the usage spool / check-in / update-health harness (x64, cl),
rem then the end-to-end exchange against the real service code.
rem Usage: tests\usage\run_tests.bat   (from anywhere)
rem Needs no resident client and never touches port 47612.
setlocal
set "VCVARS=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS%" ( echo vcvars64.bat not found: %VCVARS% & exit /b 1 )
call "%VCVARS%" >nul 2>&1
set "HERE=%~dp0"
set "ROOT=%HERE%..\.."
set "OUT=%ROOT%\build\tests\usage"
if not exist "%OUT%" mkdir "%OUT%"
rem shared\http_client.hpp runs over the hybrid transport (libcurl + OpenSSL 3.5).
set "PQC=%ROOT%\third_party\pqc_native\installed\x64\x64-windows-static"
if not exist "%PQC%\lib\libcurl.lib" ( echo pqc_native not built: run third_party\pqc_native\build.ps1 & exit /b 1 )
cl /nologo /std:c++20 /EHsc /W4 /MT /DUNICODE /D_UNICODE /DCURL_STATICLIB /I"%ROOT%\src" /I"%ROOT%\third_party\virule_core\include" /I"%PQC%\include" "%HERE%usage_tests.cpp" "%ROOT%\third_party\virule_core\time.cpp" "%ROOT%\third_party\virule_core\net\hybrid_https.cpp" /Fo"%OUT%\\" /Fe"%OUT%\usage_tests.exe" /link /LIBPATH:"%PQC%\lib" libcurl.lib libssl.lib libcrypto.lib libzs.lib crypt32.lib ws2_32.lib advapi32.lib user32.lib bcrypt.lib secur32.lib iphlpapi.lib winhttp.lib || exit /b 1
"%OUT%\usage_tests.exe" || exit /b 1
node "%ROOT%\tools\usage_checkin_test.mjs" "%OUT%\usage_tests.exe"
exit /b %ERRORLEVEL%
