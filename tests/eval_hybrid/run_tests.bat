@echo off
rem Builds and runs the hybrid evaluation chain tests (x64, cl, /MT): the
rem Client's launch chain (src\client\transfers.hpp ensure_launch_chain and
rem ensure_hybrid_chain; post-quantum spec I-4) over an in-memory service
rem signing with TEST keys. Needs OpenSSL 3.5 (third_party\pqc_native; the
rem Client's own copy, or v2_mvp's while the Client's is not built).
rem The harness links the malware scanner (through transfers.hpp), so it is
rem built and run OUTSIDE the repository, in a disposable folder that ships
rem nothing (VIRULE\docs\specs\antivirus-reputation.md).
rem Usage: tests\eval_hybrid\run_tests.bat [outdir]
setlocal
set "VCVARS=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS%" ( echo vcvars64.bat not found: %VCVARS% & exit /b 1 )
call "%VCVARS%" >nul 2>&1
set "HERE=%~dp0"
set "ROOT=%HERE%..\.."
set "OUT=%~1"
if "%OUT%"=="" set "OUT=%TEMP%\virule-tests\eval_hybrid"
set "PQC=%ROOT%\third_party\pqc_native\installed\x64\x64-windows-static"
if not exist "%PQC%\lib\libcrypto.lib" set "PQC=%ROOT%\..\v2_mvp\third_party\pqc_native\installed\x64\x64-windows-static"
if not exist "%PQC%\lib\libcrypto.lib" ( echo pqc_native not built: %PQC% & exit /b 1 )
if not exist "%OUT%" mkdir "%OUT%"
cl /nologo /std:c++20 /EHsc /W4 /MT /DUNICODE /D_UNICODE /D_CRT_SECURE_NO_WARNINGS /I"%ROOT%\src" /I"%ROOT%\third_party" /I"%ROOT%\third_party\virule_core\include" /I"%PQC%\include" "%HERE%eval_hybrid_tests.cpp" "%ROOT%\third_party\miniz\miniz.c" /Fo"%OUT%\\" /Fe"%OUT%\eval_hybrid_tests.exe" /link /LIBPATH:"%PQC%\lib" libcrypto.lib crypt32.lib ws2_32.lib advapi32.lib user32.lib bcrypt.lib || exit /b 1
"%OUT%\eval_hybrid_tests.exe"
exit /b %ERRORLEVEL%
