@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0msix\diagnose.ps1"
pause
