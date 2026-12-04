@echo off
rem Builds and runs the signed-manifest tests (x64, cl, /MT): the Client's
rem verifier (src\shared\manifest_signature.hpp; post-quantum spec section 7)
rem over manifests signed with TEST keys, in a production AND a staging build,
rem and, when the PQC test keys exist (tests\pqc_test_build\build.ps1, which
rem writes build\pqc-test-gen), in the PQC TEST FLAVOR against manifests the
rem release engines' signer (v2_mvp\helpers\hybrid_sign.mjs, test seams) signs.
rem Needs OpenSSL 3.5 (third_party\pqc_native; the Client's own copy, or
rem v2_mvp's while the Client's is not built). Starts NO client, no network.
rem Usage: tests\pqc_manifest\run_tests.bat [outdir]
setlocal
set "VCVARS=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
if not exist "%VCVARS%" ( echo vcvars64.bat not found: %VCVARS% & exit /b 1 )
call "%VCVARS%" >nul 2>&1
set "HERE=%~dp0"
set "ROOT=%HERE%..\.."
set "OUT=%~1"
if "%OUT%"=="" set "OUT=%ROOT%\build\tests\pqc_manifest"
set "PQC=%ROOT%\third_party\pqc_native\installed\x64\x64-windows-static"
if not exist "%PQC%\lib\libcrypto.lib" set "PQC=%ROOT%\..\v2_mvp\third_party\pqc_native\installed\x64\x64-windows-static"
if not exist "%PQC%\lib\libcrypto.lib" ( echo pqc_native not built: %PQC% & exit /b 1 )
if not exist "%OUT%\production" mkdir "%OUT%\production"
if not exist "%OUT%\staging" mkdir "%OUT%\staging"
set "INC=/I"%ROOT%\src" /I"%ROOT%\third_party\virule_core\include" /I"%ROOT%\third_party" /I"%PQC%\include""
set "LIBS=/link /LIBPATH:"%PQC%\lib" libcrypto.lib crypt32.lib ws2_32.lib advapi32.lib user32.lib bcrypt.lib"
cl /nologo /std:c++20 /EHsc /W4 /MT /DUNICODE /D_UNICODE %INC% "%HERE%manifest_tests.cpp" /Fo"%OUT%\production\\" /Fe"%OUT%\production\manifest_tests.exe" %LIBS% || exit /b 1
cl /nologo /std:c++20 /EHsc /W4 /MT /DUNICODE /D_UNICODE /DVIRULE_ENV_STAGING %INC% "%HERE%manifest_tests.cpp" /Fo"%OUT%\staging\\" /Fe"%OUT%\staging\manifest_tests.exe" %LIBS% || exit /b 1
echo === production build
"%OUT%\production\manifest_tests.exe" || exit /b 1
echo === staging build
"%OUT%\staging\manifest_tests.exe" || exit /b 1
set "GEN=%ROOT%\build\pqc-test-gen"
if not exist "%GEN%\pqc_test_hybrid_keys.hpp" ( echo === PQC test flavor skipped: no test keys ^(tests\pqc_test_build\build.ps1^) & exit /b 0 )
if not exist "%OUT%\pqctest" mkdir "%OUT%\pqctest"
set "SIGNER=%ROOT%\..\v2_mvp\helpers\hybrid_sign.mjs"
set "SEAMS=--key "%GEN%\manifest_test_key.json" --registry "%GEN%\test_registry.json" --test-urls loopback"
node "%HERE%make_test_manifests.mjs" "%OUT%\pqctest" || exit /b 1
node "%SIGNER%" sign --env staging --kind admin --in "%OUT%\pqctest\admin.json" --out "%OUT%\pqctest\admin.signed.json" --live-serial 0 %SEAMS% || exit /b 1
node "%SIGNER%" sign --env staging --kind client --in "%OUT%\pqctest\client.json" --out "%OUT%\pqctest\client.signed.json" --live-serial 0 %SEAMS% || exit /b 1
cl /nologo /std:c++20 /EHsc /W4 /MT /DUNICODE /D_UNICODE /DVIRULE_ENV_STAGING /DVIRULE_TEST_HYBRID_KEYS %INC% /I"%GEN%" "%HERE%manifest_tests.cpp" /Fo"%OUT%\pqctest\\" /Fe"%OUT%\pqctest\manifest_tests.exe" %LIBS% || exit /b 1
echo === PQC test flavor (signed by hybrid_sign.mjs)
"%OUT%\pqctest\manifest_tests.exe" "%OUT%\pqctest\admin.signed.json" "%OUT%\pqctest\client.signed.json"
exit /b %ERRORLEVEL%
