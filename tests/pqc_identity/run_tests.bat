@echo off
rem Builds and runs the post-quantum identity tests (x64, cl, /MT): the
rem ML-DSA-65 sidecar, the hybrid proof and rollover signatures, and the
rem ML-DSA-65 DPoP device key and proof (src\shared\machine_pq.hpp,
rem src\shared\account_store.hpp, src\client\account.hpp), with the REAL files,
rem DPAPI and OpenSSL inside a sandboxed LOCALAPPDATA under %%TEMP%%. Needs
rem OpenSSL 3.5 (third_party\pqc_native; the Client's own copy, or v2_mvp's
rem while the Client's is not built). Starts NO client, no network.
rem Usage: tests\pqc_identity\run_tests.bat [outdir]
setlocal
set "VCVARS=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS%" ( echo vcvars64.bat not found: %VCVARS% & exit /b 1 )
call "%VCVARS%" >nul 2>&1
set "HERE=%~dp0"
set "ROOT=%HERE%..\.."
set "OUT=%~1"
if "%OUT%"=="" set "OUT=%ROOT%\build\tests\pqc_identity"
set "PQC=%ROOT%\third_party\pqc_native\installed\x64\x64-windows-static"
if not exist "%PQC%\lib\libcrypto.lib" set "PQC=%ROOT%\..\v2_mvp\third_party\pqc_native\installed\x64\x64-windows-static"
if not exist "%PQC%\lib\libcrypto.lib" ( echo pqc_native not built: %PQC% & exit /b 1 )
if not exist "%OUT%" mkdir "%OUT%"
cl /nologo /std:c++20 /EHsc /W4 /MT /DUNICODE /D_UNICODE /D_CRT_SECURE_NO_WARNINGS /I"%ROOT%\src" /I"%ROOT%\third_party\virule_core\include" /I"%ROOT%\third_party" /I"%PQC%\include" "%HERE%identity_tests.cpp" "%ROOT%\third_party\virule_core\time.cpp" /Fo"%OUT%\\" /Fe"%OUT%\identity_tests.exe" /link /LIBPATH:"%PQC%\lib" libcrypto.lib crypt32.lib ws2_32.lib advapi32.lib user32.lib bcrypt.lib || exit /b 1
"%OUT%\identity_tests.exe"
exit /b %ERRORLEVEL%
