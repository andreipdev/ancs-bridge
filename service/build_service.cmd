@echo off
rem Builds build\bin\ancsbridged.exe, the background service (/SUBSYSTEM:WINDOWS, no window).
setlocal
call "%~dp0..\tools\msvc_env.cmd" || exit /b 1
for %%R in ("%~dp0..") do set "ROOT=%%~fR"
set "OUT=%ROOT%\build\service\exe"
set "BIN=%ROOT%\build\bin"
if not exist "%OUT%" mkdir "%OUT%"
if not exist "%BIN%" mkdir "%BIN%"
pushd "%OUT%"
cl.exe /nologo /utf-8 /std:c++20 /EHsc /O2 /MT /W4 /WX /permissive- /DUNICODE /D_UNICODE /DNOMINMAX ^
  /I "%ROOT%" /Fe:"%BIN%\ancsbridged.exe" "%ROOT%\service\main.cpp" ^
  /link /SUBSYSTEM:WINDOWS windowsapp.lib crypt32.lib advapi32.lib user32.lib shell32.lib ole32.lib uuid.lib
set ERR=%ERRORLEVEL%
popd
if not "%ERR%"=="0" exit /b 1
echo built %BIN%\ancsbridged.exe
exit /b 0
