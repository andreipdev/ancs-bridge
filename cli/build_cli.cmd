@echo off
rem Builds build\bin\ancsbridge.exe, the command-line client, and checks that it imports no
rem networking DLL.
setlocal
call "%~dp0..\tools\msvc_env.cmd" || exit /b 1
for %%R in ("%~dp0..") do set "ROOT=%%~fR"
set "OUT=%ROOT%\build\cli\rel"
set "BIN=%ROOT%\build\bin"
if not exist "%OUT%" mkdir "%OUT%"
if not exist "%BIN%" mkdir "%BIN%"
pushd "%OUT%"
cl.exe /nologo /utf-8 /std:c++20 /EHsc /O2 /MT /W4 /WX /permissive- /DUNICODE /D_UNICODE /DNOMINMAX ^
  /I "%ROOT%" /Fe:"%BIN%\ancsbridge.exe" "%ROOT%\cli\ancsbridge.cpp" ^
  /link /SUBSYSTEM:CONSOLE windowsapp.lib crypt32.lib advapi32.lib
set ERR=%ERRORLEVEL%
popd
if not "%ERR%"=="0" exit /b 1
dumpbin /nologo /imports "%BIN%\ancsbridge.exe" > "%OUT%\imports.txt" || (echo dumpbin failed & exit /b 1)
findstr /c:"Section contains the following imports" "%OUT%\imports.txt" >nul || (echo dumpbin produced no import list & exit /b 1)
findstr /i "ws2_32 wsock32 mswsock winhttp wininet webio urlmon iphlpapi dnsapi netapi32 winsock" "%OUT%\imports.txt" >nul && (echo ancsbridge.exe imports a networking DLL & exit /b 1)
echo built %BIN%\ancsbridge.exe
exit /b 0
