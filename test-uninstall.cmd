@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0msix\build-msix.ps1" -Unregister
pause
