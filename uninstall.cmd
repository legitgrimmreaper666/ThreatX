@echo off
setlocal
set "DEST=%LOCALAPPDATA%\Programs\MOTW"
if exist "%DEST%\MOTW.exe" ("%DEST%\MOTW.exe" --unregister --quiet) else (
  reg delete "HKCU\Software\Classes\*\shell\MOTW" /f >nul 2>&1
  reg delete "HKCU\Software\Classes\Directory\shell\MOTW" /f >nul 2>&1
)
del /q "%APPDATA%\Microsoft\Windows\Start Menu\Programs\MOTW.lnk" >nul 2>&1
rmdir /s /q "%DEST%" >nul 2>&1
echo MOTW removed, including the right-click menu entry.
pause
