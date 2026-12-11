@echo off
rem CLI: build ancsbridge.exe next to cli_test.exe (the process-level tests run it), then build
rem and run the offline tests (a fake pipe server inside cli_test.exe).
setlocal
call "%~dp0..\tools\msvc_env.cmd" || exit /b 1
for %%R in ("%~dp0..") do set "ROOT=%%~fR"
set "OUT=%ROOT%\build\cli"
if not exist "%OUT%\tmp" mkdir "%OUT%\tmp"
pushd "%OUT%"
cl.exe /nologo /utf-8 /std:c++20 /EHsc /O2 /MT /W4 /WX /permissive- /DUNICODE /D_UNICODE /DNOMINMAX ^
  /I "%ROOT%" /Fe:"%OUT%\ancsbridge.exe" "%ROOT%\cli\ancsbridge.cpp" ^
  /link /SUBSYSTEM:CONSOLE windowsapp.lib crypt32.lib advapi32.lib > "%OUT%\exe_build.log" 2>&1
set ERR=%ERRORLEVEL%
popd
if not "%ERR%"=="0" (type "%OUT%\exe_build.log" & echo {"ok":false,"suite":"cli","passed":0,"failed":["build_exe"]} & exit /b 1)
call "%~dp0..\tools\test_suite.cmd" cli cli_test
