@echo off
rem Builds and runs the QA-credential-at-first-need tests (x64, cl, /MT):
rem client\qa_flow.hpp hybrid_refresh_now, the Client half of the trigger a QA
rem build's wrapper sends over the local bridge ({"type":"qa_hybrid_refresh"};
rem v2_mvp wrapper_runtime local_client_bridge qa_hybrid_refresh). In a
rem sandboxed LOCALAPPDATA with no QA credential the pass makes no network
rem call. Starts NO client, never touches port 47612.
rem Usage: tests\qa_trigger\run_tests.bat [outdir]
setlocal
set "VCVARS=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS%" ( echo vcvars64.bat not found: %VCVARS% & exit /b 1 )
call "%VCVARS%" >nul 2>&1
set "HERE=%~dp0"
set "ROOT=%HERE%..\.."
set "OUT=%~1"
if "%OUT%"=="" set "OUT=%ROOT%\build\tests\qa_trigger"
set "PQC=%ROOT%\third_party\pqc_native\installed\x64\x64-windows-static"
if not exist "%PQC%\lib\libcurl.lib" ( echo pqc_native not built: run third_party\pqc_native\build.ps1 & exit /b 1 )
if not exist "%OUT%" mkdir "%OUT%"
cl /nologo /std:c++20 /EHsc /W4 /MT /DUNICODE /D_UNICODE /D_CRT_SECURE_NO_WARNINGS /DCURL_STATICLIB /I"%ROOT%\src" /I"%ROOT%\third_party" /I"%ROOT%\third_party\virule_core\include" /I"%PQC%\include" "%HERE%qa_trigger_tests.cpp" "%ROOT%\third_party\virule_core\time.cpp" "%ROOT%\third_party\virule_core\net\hybrid_https.cpp" /Fo"%OUT%\\" /Fe"%OUT%\qa_trigger_tests.exe" /link /LIBPATH:"%PQC%\lib" libcurl.lib libssl.lib libcrypto.lib libzs.lib crypt32.lib ws2_32.lib advapi32.lib user32.lib bcrypt.lib secur32.lib iphlpapi.lib winhttp.lib gdi32.lib shell32.lib ole32.lib || exit /b 1
"%OUT%\qa_trigger_tests.exe"
exit /b %ERRORLEVEL%
