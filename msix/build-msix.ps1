# Builds the MOTW MSIX package (or a test install) from MOTW.exe + MotwShell.dll + AppxManifest.
#   build-msix.ps1            -> Output\MOTW_<version>_x64.msix   (for the Store)
#   build-msix.ps1 -Register  -> installs the unpacked package on this PC for testing (needs Developer Mode)
#   build-msix.ps1 -Unregister
param([switch]$Register, [switch]$Unregister)
$ErrorActionPreference = 'Stop'
$root   = Split-Path -Parent $PSScriptRoot
$msix   = $PSScriptRoot
$out    = Join-Path $root 'Output'
$layout = Join-Path $out 'msix-layout'
$id     = Get-Content (Join-Path $msix 'package-identity.json') -Raw | ConvertFrom-Json

function Fail($msg) { Write-Host "`n$msg" -ForegroundColor Red; exit 1 }

if ($Unregister) {
    $p = Get-AppxPackage -Name $id.Name
    if ($p) { $p | Remove-AppxPackage; Write-Host "Removed $($id.Name)." } else { Write-Host "$($id.Name) is not installed." }
    exit 0
}

# 1. Compile MOTW.exe
Write-Host 'Compiling MOTW.exe ...'
& (Join-Path $root 'build.cmd')
if ($LASTEXITCODE -ne 0) { Fail 'MOTW.exe build failed.' }

$isDev = $id.Name -eq 'MOTW.Dev'
if ($Register) {
    $existing = Get-AppxPackage -Name $id.Name
    if ($existing) { Write-Host 'Removing the previous test install ...'; $existing | Remove-AppxPackage }
}

# 2. Lay out the package folder
if (Test-Path $layout) { Remove-Item $layout -Recurse -Force }
New-Item -ItemType Directory -Path $layout | Out-Null
Copy-Item (Join-Path $root 'MOTW.exe') $layout
Copy-Item (Join-Path $root 'shell\MotwShell.dll') $layout
Copy-Item (Join-Path $msix 'Assets') (Join-Path $layout 'Assets') -Recurse
# Files extracted from a downloaded zip carry Mark-of-the-Web; strip it so Windows (e.g. Smart App
# Control) doesn't refuse to load the unsigned DLL during local testing.
Get-ChildItem $layout -Recurse -File | Unblock-File

$esc = { param($s) [Security.SecurityElement]::Escape([string]$s) }
$xml = Get-Content (Join-Path $msix 'AppxManifest.template.xml') -Raw
$displayName = if ($id.DisplayName) { $id.DisplayName } else { 'MOTW' }
$xml = $xml.Replace('__DISPLAY_NAME__', (& $esc $displayName))
$xml = $xml.Replace('__PUBLISHER_DISPLAY__', (& $esc $id.PublisherDisplayName))
$xml = $xml.Replace('__PUBLISHER__', (& $esc $id.Publisher))
$xml = $xml.Replace('__NAME__', (& $esc $id.Name))
$xml = $xml.Replace('__VERSION__', (& $esc $id.Version))
[IO.File]::WriteAllText((Join-Path $layout 'AppxManifest.xml'), $xml, (New-Object Text.UTF8Encoding($false)))

$classic = Test-Path 'HKCU:\Software\Classes\*\shell\MOTW'
if ($classic) {
    Write-Host "`nNote: the non-Store MOTW right-click entry is still registered (from install.cmd / MOTW-Setup)." -ForegroundColor Yellow
    Write-Host 'You will see two "Display MOTW Info" entries until you uninstall that version or run uninstall.cmd.' -ForegroundColor Yellow
}

# 3a. Test install on this PC
if ($Register) {
    $dev = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' -ErrorAction SilentlyContinue
    if (-not $dev -or $dev.AllowDevelopmentWithoutDevLicense -ne 1) {
        Fail "Developer Mode is off. Turn it on in Settings > System > Advanced > For developers > Developer Mode (older Windows: Settings > System > For developers), then run this again."
    }
    Add-AppxPackage -Register (Join-Path $layout 'AppxManifest.xml')
    Write-Host "`nInstalled MOTW for testing from:`n  $layout" -ForegroundColor Green
    Write-Host 'Leave that folder in place while testing. Start MOTW from the Start menu, or right-click any file > Display MOTW Info.'
    Write-Host 'If the right-click entry does not show at once, restart File Explorer (or sign out and back in).'
    Write-Host 'Remove the test install with test-uninstall.cmd.'
    exit 0
}

# 3b. Pack the .msix for the Store
$makeappx = $null
$kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
if (Test-Path $kits) {
    $makeappx = Get-ChildItem $kits -Recurse -Filter makeappx.exe -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match '\\x64\\' } | Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName
}
if (-not $makeappx) {
    $mpt = Get-AppxPackage -Name 'Microsoft.MSIXPackagingTool' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($mpt) {
        $cand = Get-ChildItem $mpt.InstallLocation -Recurse -Filter makeappx.exe -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName
        if ($cand) { $makeappx = $cand }
    }
}
if (-not $makeappx) {
    Fail "MakeAppx.exe was not found. Install the Windows SDK with:`n    winget install Microsoft.WindowsSDK.10.0.26100`nthen run this again."
}

$pkg = Join-Path $out ("MOTW_{0}_x64.msix" -f $id.Version)
if (Test-Path $pkg) {
    try { Remove-Item $pkg -Force -ErrorAction Stop }
    catch { Fail "Can't replace $pkg because another program is using it (App Installer, a File Explorer preview, or an upload in progress). Close it and run this again." }
}
Write-Host "Packing with $makeappx ..."
& $makeappx pack /d $layout /p $pkg /o
if ($LASTEXITCODE -ne 0) { Fail 'MakeAppx failed (see the messages above).' }

Write-Host "`nCreated: $pkg" -ForegroundColor Green
if ($isDev) {
    Write-Host 'This package uses the test identity (MOTW.Dev). Put your Partner Center values in msix\package-identity.json before uploading to the Store.' -ForegroundColor Yellow
} else {
    Write-Host 'Upload it in Partner Center > your submission > Packages. The Store signs it, so it does not need signing first.'
}
