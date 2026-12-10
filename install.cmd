@echo off
setlocal
cd /d "%~dp0"
if not exist MOTW.exe call build.cmd || goto :fail

set "DEST=%LOCALAPPDATA%\Programs\MOTW"
if not exist "%DEST%" mkdir "%DEST%"
copy /y MOTW.exe "%DEST%\MOTW.exe" >nul || goto :fail

"%DEST%\MOTW.exe" --register --quiet || goto :fail

powershell -NoProfile -Command "$s=(New-Object -ComObject WScript.Shell).CreateShortcut([Environment]::GetFolderPath('Programs')+'\MOTW.lnk'); $s.TargetPath='%DEST%\MOTW.exe'; $s.Description='Mark-of-the-Web viewer'; $s.Save()" >nul 2>&1

echo.
echo MOTW installed to %DEST%
echo "Display MOTW Info" added to the Explorer right-click menu (current user only, no admin needed).
echo On Windows 11 it is under "Show more options" (or Shift+F10).
echo A Start menu shortcut named MOTW was created.
pause
exit /b 0
:fail
echo Install failed.
pause
exit /b 1
