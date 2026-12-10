@echo off
setlocal
cd /d "%~dp0"

call build.cmd || goto :fail

set "ISCC="
for %%P in ("%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe" "%ProgramFiles%\Inno Setup 6\ISCC.exe" "%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe") do if exist %%P set "ISCC=%%~P"
if not defined ISCC for /f "delims=" %%I in ('where ISCC.exe 2^>nul') do set "ISCC=%%I"
if not defined ISCC (
  echo.
  echo Inno Setup 6 was not found. Install it with:
  echo     winget install JRSoftware.InnoSetup
  echo or download it from https://jrsoftware.org/isdl.php , then run this again.
  goto :fail
)

set "VER="
for /f "delims=" %%V in ('powershell -NoProfile -ExecutionPolicy Bypass -File "msix\get-version.ps1" -Short') do set "VER=%%V"
if not defined VER set "VER=1.0.0"

echo Building installer %VER% with "%ISCC%" ...
"%ISCC%" /Q "/DAppVersion=%VER%" installer\MOTW.iss || goto :fail
echo.
echo Done: %CD%\Output\MOTW-Setup-%VER%.exe
pause
exit /b 0
:fail
echo.
echo Installer build failed.
pause
exit /b 1
