@echo off
rem Puts the x64 MSVC toolchain on PATH: Visual Studio 2022 (or later, or Build Tools) with the
rem "Desktop development with C++" workload and a Windows 10/11 SDK. Does nothing when cl.exe is
rem already on PATH (for example in a Developer Command Prompt). Optional: set ANCSB_SDK to a
rem specific SDK version (e.g. 10.0.26100.0); by default vcvars picks the newest installed SDK.
where cl.exe >nul 2>&1 && exit /b 0
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" (
  echo vswhere.exe not found. Install Visual Studio 2022 with "Desktop development with C++".
  exit /b 1
)
set "VSDIR="
for /f "usebackq tokens=*" %%I in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSDIR=%%I"
if not defined VSDIR (
  echo No Visual Studio installation with the x64 C++ tools was found.
  exit /b 1
)
call "%VSDIR%\VC\Auxiliary\Build\vcvars64.bat" %ANCSB_SDK% >nul 2>&1 || exit /b 1
where cl.exe >nul 2>&1 || (echo vcvars64.bat did not put cl.exe on PATH & exit /b 1)
exit /b 0
