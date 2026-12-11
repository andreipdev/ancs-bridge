@echo off
rem Transport: compile every header stand-alone, then build and run the offline tests.
rem The tests never activate a Bluetooth, Enumeration or Radios class.
setlocal
call "%~dp0..\tools\msvc_env.cmd" || exit /b 1
for %%R in ("%~dp0..") do set "ROOT=%%~fR"
set "OUT=%ROOT%\build\transport"
if not exist "%OUT%\tmp" mkdir "%OUT%\tmp"
pushd "%OUT%"
for %%H in (transport_logic gatt_link device_finder solicit_advert winrt_transport) do (
  echo #include "transport/%%H.h"> "%OUT%\only_%%H.cpp"
  cl.exe /nologo /utf-8 /std:c++20 /EHsc /O2 /MT /W4 /WX /permissive- /DUNICODE /D_UNICODE /DNOMINMAX ^
    /I "%ROOT%" /c "%OUT%\only_%%H.cpp" > "%OUT%\only_%%H.log" 2>&1 || (type "%OUT%\only_%%H.log" & popd & exit /b 1)
)
popd
call "%~dp0..\tools\test_suite.cmd" transport transport_test
