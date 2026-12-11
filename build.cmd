@echo off
rem ancs-bridge: run every offline test suite, build the two executables into build\bin\ and run
rem the no-network audit. Any failure stops the build. Uses no Bluetooth API and installs nothing.
setlocal
set "ROOT=%~dp0"
if not exist "%ROOT%build" mkdir "%ROOT%build"
for %%P in (ancs store engine transport) do call :suite %%P || exit /b 1
echo === ancsbridged.exe
call "%ROOT%service\build_service.cmd" || (echo BUILD FAILED: ancsbridged.exe & exit /b 1)
echo === ancsbridge.exe
call "%ROOT%cli\build_cli.cmd" || (echo BUILD FAILED: ancsbridge.exe & exit /b 1)
rem the service suite also runs its process tests against build\bin\ancsbridged.exe
for %%P in (service cli) do call :suite %%P || exit /b 1
echo === no-network audit
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ROOT%scripts\Audit-NoNetwork.ps1" || (echo BUILD FAILED: audit & exit /b 1)
echo BUILD OK
exit /b 0

:suite
echo === %1 tests
call "%ROOT%%1\build_test.cmd" > "%ROOT%build\%1_test.log" 2>&1
if errorlevel 1 (
  type "%ROOT%build\%1_test.log"
  echo BUILD FAILED in %1 tests
  exit /b 1
)
findstr /b /c:"{\"ok\":true" "%ROOT%build\%1_test.log"
exit /b 0
