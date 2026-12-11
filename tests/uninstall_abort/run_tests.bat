@echo off
rem Builds and runs the uninstall abort rule test (x64, cl): a refused or
rem unsuccessful uninstall leaves VIRULE operational (client\uninstall_abort.hpp,
rem owner brief 2026-12-11, audit D4). Pure: fakes only. Never touches the
rem real uninstall latch (HKCU\Software\VIRULE\Lifecycle), VIRULE Service or
rem any installed VIRULE.
rem Usage: tests\uninstall_abort\run_tests.bat [outdir]
setlocal
set "VCVARS=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS%" ( echo vcvars64.bat not found: %VCVARS% & exit /b 1 )
call "%VCVARS%" >nul 2>&1
set "HERE=%~dp0"
set "ROOT=%HERE%..\.."
set "OUT=%~1"
if "%OUT%"=="" set "OUT=%ROOT%\build\tests\uninstall_abort"
if not exist "%OUT%" mkdir "%OUT%"
cl /nologo /std:c++20 /EHsc /W4 /DUNICODE /D_UNICODE /I"%ROOT%\src" "%HERE%uninstall_abort_tests.cpp" /Fo"%OUT%\\" /Fe"%OUT%\uninstall_abort_tests.exe" || exit /b 1
"%OUT%\uninstall_abort_tests.exe"
exit /b %ERRORLEVEL%
