@echo off
rem Service host: build and run the offline tests. If build\bin\ancsbridged.exe exists, the
rem process tests also run against it (fake phone, private instance and data folder).
setlocal
for %%R in ("%~dp0..") do set "ROOT=%%~fR"
if exist "%ROOT%\build\bin\ancsbridged.exe" (
  call "%~dp0..\tools\test_suite.cmd" service service_test user32.lib --process "%ROOT%\build\bin\ancsbridged.exe"
) else (
  call "%~dp0..\tools\test_suite.cmd" service service_test user32.lib
)
exit /b %ERRORLEVEL%
