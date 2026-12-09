<#
  Builds ThreatX.exe and the ThreatX-Setup installer.

  Usage (from the ThreatX folder, in PowerShell):
      powershell -ExecutionPolicy Bypass -File scripts\build.ps1
  Options:
      -SkipInstaller   only build publish\ThreatX.exe
#>
param([switch]$SkipInstaller)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

Write-Host ""
Write-Host "==> Checking the .NET SDK" -ForegroundColor Cyan
$sdk = (& dotnet --list-sdks) 2>$null
if (-not ($sdk -match '^10\.')) {
    throw ".NET 10 SDK not found. Install it with:  winget install Microsoft.DotNet.SDK.10   (then open a NEW PowerShell window)"
}
& dotnet --version

Write-Host ""
Write-Host "==> Publishing ThreatX.exe (self-contained single file, no .NET needed on the target PC)" -ForegroundColor Cyan
if (Test-Path publish) { Remove-Item publish -Recurse -Force }
& dotnet publish src\ThreatX\ThreatX.csproj -c Release -r win-x64 --self-contained true `
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true `
    -p:DebugType=none -o publish
if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed - scroll up for the first error." }
Write-Host "    Built: $root\publish\ThreatX.exe" -ForegroundColor Green

if ($SkipInstaller) { return }

Write-Host ""
Write-Host "==> Building the installer with Inno Setup" -ForegroundColor Cyan
$iscc = @(
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) {
    throw "Inno Setup 6 not found. Install it with:  winget install JRSoftware.InnoSetup"
}
& $iscc installer\ThreatX.iss
if ($LASTEXITCODE -ne 0) { throw "Inno Setup failed." }

$setup = Get-ChildItem installer\Output\ThreatX-Setup-*.exe | Sort-Object LastWriteTime -Descending | Select-Object -First 1
Write-Host ""
Write-Host "    Installer ready: $($setup.FullName)" -ForegroundColor Green
Write-Host "    Double-click it to install ThreatX." -ForegroundColor Green
