@echo off
rem THE A2 RE-PROOF BEFORE EVERY PLAY (client/launch_reproof.hpp): pure, fakes only.
setlocal
call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
set "HERE=%~dp0"
set "OUT=%TEMP%\virule-tests\launch_reproof"
if not exist "%OUT%" mkdir "%OUT%"
cl /nologo /std:c++20 /EHsc /W4 /WX /MT /I"%HERE%..\..\src" "%HERE%launch_reproof_tests.cpp" /Fo"%OUT%\\" /Fe"%OUT%\launch_reproof_tests.exe" || exit /b 1
"%OUT%\launch_reproof_tests.exe"
