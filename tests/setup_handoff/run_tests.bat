@echo off
rem Builds and runs the Setup handoff listener test (x64, cl, /MT) TWICE: as a
rem production build (no define) and as a staging build (/DVIRULE_ENV_STAGING);
rem the listener has no environment branch, so both builds must pass
rem (setup\handoff_listener.hpp: exclusive bind and this-Windows-user-only
rem connections, audit LA-5). Starts NO Setup and NO client and never touches
rem port 47613 or 47612: the real listener runs on an ephemeral loopback port,
rem with LOCALAPPDATA redirected to a %TEMP% sandbox.
rem Usage: tests\setup_handoff\run_tests.bat [outdir]
setlocal
set "VCVARS=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS%" ( echo vcvars64.bat not found: %VCVARS% & exit /b 1 )
call "%VCVARS%" >nul 2>&1
set "HERE=%~dp0"
set "ROOT=%HERE%..\.."
set "OUT=%~1"
if "%OUT%"=="" set "OUT=%ROOT%\build\tests\setup_handoff"
set "PQC=%ROOT%\third_party\pqc_native\installed\x64\x64-windows-static"
if not exist "%PQC%\lib\libcrypto.lib" set "PQC=%ROOT%\..\v2_mvp\third_party\pqc_native\installed\x64\x64-windows-static"
if not exist "%PQC%\lib\libcrypto.lib" ( echo pqc_native not built: %PQC% & exit /b 1 )
if not exist "%OUT%\production" mkdir "%OUT%\production"
if not exist "%OUT%\staging" mkdir "%OUT%\staging"
set "CLFLAGS=/nologo /std:c++20 /EHsc /W4 /MT /DUNICODE /D_UNICODE /I"%ROOT%\src" /I"%ROOT%\third_party\virule_core\include" /I"%ROOT%\third_party" /I"%PQC%\include""
set "SOURCES="%HERE%setup_handoff_tests.cpp" "%ROOT%\third_party\virule_core\time.cpp""
set "LIBS=/link /LIBPATH:"%PQC%\lib" libcrypto.lib crypt32.lib ws2_32.lib advapi32.lib user32.lib bcrypt.lib shell32.lib ole32.lib iphlpapi.lib wintrust.lib"
cl %CLFLAGS% %SOURCES% /Fo"%OUT%\production\\" /Fe"%OUT%\production\setup_handoff_tests.exe" %LIBS% || exit /b 1
cl %CLFLAGS% /DVIRULE_ENV_STAGING %SOURCES% /Fo"%OUT%\staging\\" /Fe"%OUT%\staging\setup_handoff_tests.exe" %LIBS% || exit /b 1
"%OUT%\production\setup_handoff_tests.exe" || exit /b 1
"%OUT%\staging\setup_handoff_tests.exe"
exit /b %ERRORLEVEL%
