@echo off
rem Builds and runs one offline test suite: test_suite.cmd <package> <test source name> [extra libs]
rem Output and objects go to build\<package>. Prints the suite's one-line JSON result.
setlocal
call "%~dp0msvc_env.cmd" || exit /b 1
for %%R in ("%~dp0..") do set "ROOT=%%~fR"
set "OUT=%ROOT%\build\%~1"
if not exist "%OUT%\tmp" mkdir "%OUT%\tmp"
pushd "%OUT%"
cl.exe /nologo /utf-8 /std:c++20 /EHsc /O2 /MT /W4 /WX /permissive- /DUNICODE /D_UNICODE /DNOMINMAX ^
  /I "%ROOT%" /Fe:"%OUT%\%~2.exe" "%ROOT%\%~1\%~2.cpp" ^
  /link /SUBSYSTEM:CONSOLE windowsapp.lib crypt32.lib advapi32.lib %~3 > "%OUT%\build.log" 2>&1
if errorlevel 1 (
  type "%OUT%\build.log"
  echo {"ok":false,"suite":"%~1","passed":0,"failed":["build"]}
  popd
  exit /b 1
)
popd
"%OUT%\%~2.exe" %4 %5
exit /b %ERRORLEVEL%
