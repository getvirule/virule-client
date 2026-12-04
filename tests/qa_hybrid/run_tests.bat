@echo off
rem Builds and runs the hybrid QA tests (x64, cl, /MT): the hybrid tester
rem credential store and the automatic one-time rollover and credential pass
rem (src\shared\qa_credential.hpp, src\shared\qa_hybrid.hpp; post-quantum spec
rem I-5, I-5a), with TEST keys and fakes. Needs OpenSSL 3.5
rem (third_party\pqc_native; the Client's own copy, or v2_mvp's while the
rem Client's is not built). Starts NO client, no network.
rem Usage: tests\qa_hybrid\run_tests.bat [outdir]
setlocal
set "VCVARS=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS%" ( echo vcvars64.bat not found: %VCVARS% & exit /b 1 )
call "%VCVARS%" >nul 2>&1
set "HERE=%~dp0"
set "ROOT=%HERE%..\.."
set "OUT=%~1"
if "%OUT%"=="" set "OUT=%ROOT%\build\tests\qa_hybrid"
set "PQC=%ROOT%\third_party\pqc_native\installed\x64\x64-windows-static"
if not exist "%PQC%\lib\libcrypto.lib" set "PQC=%ROOT%\..\v2_mvp\third_party\pqc_native\installed\x64\x64-windows-static"
if not exist "%PQC%\lib\libcrypto.lib" ( echo pqc_native not built: %PQC% & exit /b 1 )
if not exist "%OUT%" mkdir "%OUT%"
cl /nologo /std:c++20 /EHsc /W4 /MT /DUNICODE /D_UNICODE /I"%ROOT%\src" /I"%ROOT%\third_party\virule_core\include" /I"%ROOT%\third_party" /I"%PQC%\include" "%HERE%qa_hybrid_tests.cpp" /Fo"%OUT%\\" /Fe"%OUT%\qa_hybrid_tests.exe" /link /LIBPATH:"%PQC%\lib" libcrypto.lib crypt32.lib ws2_32.lib advapi32.lib user32.lib bcrypt.lib || exit /b 1
"%OUT%\qa_hybrid_tests.exe"
exit /b %ERRORLEVEL%
