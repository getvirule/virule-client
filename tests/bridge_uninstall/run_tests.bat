@echo off
rem Builds and runs the hybrid uninstall authorization and bridge frame-bound
rem tests (x64, cl, /MT) TWICE: as a production build (no define) and as a
rem staging build (/DVIRULE_ENV_STAGING), so each build's own key table and
rem site origin are the ones exercised (client\uninstall_authorization.hpp,
rem client\bridge.hpp; post-quantum spec section 9). TEST keys only. Needs
rem OpenSSL 3.5 (third_party\pqc_native; the Client's own copy, or v2_mvp's
rem while the Client's is not built). Starts NO client and never touches port
rem 47612: the real bridge connection handler runs on an ephemeral loopback
rem port, with LOCALAPPDATA redirected to a %TEMP% sandbox.
rem Usage: tests\bridge_uninstall\run_tests.bat [outdir]
setlocal
set "VCVARS=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS%" ( echo vcvars64.bat not found: %VCVARS% & exit /b 1 )
call "%VCVARS%" >nul 2>&1
set "HERE=%~dp0"
set "ROOT=%HERE%..\.."
set "OUT=%~1"
if "%OUT%"=="" set "OUT=%ROOT%\build\tests\bridge_uninstall"
set "PQC=%ROOT%\third_party\pqc_native\installed\x64\x64-windows-static"
if not exist "%PQC%\lib\libcrypto.lib" set "PQC=%ROOT%\..\v2_mvp\third_party\pqc_native\installed\x64\x64-windows-static"
if not exist "%PQC%\lib\libcrypto.lib" ( echo pqc_native not built: %PQC% & exit /b 1 )
if not exist "%OUT%\production" mkdir "%OUT%\production"
if not exist "%OUT%\staging" mkdir "%OUT%\staging"
set "CLFLAGS=/nologo /std:c++20 /EHsc /W4 /MT /DUNICODE /D_UNICODE /I"%ROOT%\src" /I"%ROOT%\third_party\virule_core\include" /I"%ROOT%\third_party" /I"%PQC%\include""
set "SOURCES="%HERE%bridge_uninstall_tests.cpp" "%ROOT%\third_party\virule_core\time.cpp""
set "LIBS=/link /LIBPATH:"%PQC%\lib" libcrypto.lib crypt32.lib ws2_32.lib advapi32.lib user32.lib bcrypt.lib shell32.lib ole32.lib iphlpapi.lib wintrust.lib"
cl %CLFLAGS% %SOURCES% /Fo"%OUT%\production\\" /Fe"%OUT%\production\bridge_uninstall_tests.exe" %LIBS% || exit /b 1
cl %CLFLAGS% /DVIRULE_ENV_STAGING %SOURCES% /Fo"%OUT%\staging\\" /Fe"%OUT%\staging\bridge_uninstall_tests.exe" %LIBS% || exit /b 1
"%OUT%\production\bridge_uninstall_tests.exe" || exit /b 1
"%OUT%\staging\bridge_uninstall_tests.exe"
exit /b %ERRORLEVEL%
