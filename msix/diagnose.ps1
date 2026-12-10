# Collects information about why the MOTW right-click entry may not appear, and copies it to the clipboard.
$ErrorActionPreference = 'Continue'
$clsid = '9F741D42-69E8-47CA-9BE3-8D05181E4273'
$id = Get-Content (Join-Path $PSScriptRoot 'package-identity.json') -Raw | ConvertFrom-Json
$out = New-Object System.Collections.Generic.List[string]
function Say($s) { $out.Add([string]$s); Write-Host $s }

Say "=== MOTW diagnostics  $(Get-Date -Format s)"
$os = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
Say "Windows: $($os.ProductName) $($os.DisplayVersion) build $($os.CurrentBuild).$($os.UBR)"

$dev = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' -ErrorAction SilentlyContinue).AllowDevelopmentWithoutDevLicense
Say "Developer Mode: $dev"
$sac = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -ErrorAction SilentlyContinue).VerifiedAndReputablePolicyState
Say "Smart App Control state: $sac  (0 = off, 1 = on, 2 = evaluation)"

Say "`n--- Installed MOTW packages"
$pkgs = Get-AppxPackage | Where-Object { $_.Name -like '*MOTW*' }
if (-not $pkgs) { Say "None found." }
foreach ($p in $pkgs) {
    Say "$($p.Name)  $($p.Version)  Status=$($p.Status)  DevMode=$($p.IsDevelopmentMode)  SignatureKind=$($p.SignatureKind)"
    Say "  InstallLocation: $($p.InstallLocation)"
    $dll = Join-Path $p.InstallLocation 'MotwShell.dll'
    if (Test-Path $dll) {
        $streams = (Get-Item $dll -Stream * | ForEach-Object { $_.Stream }) -join ', '
        Say "  MotwShell.dll present ($((Get-Item $dll).Length) bytes), streams: $streams"
    } else { Say "  MotwShell.dll MISSING" }
    $exe = Join-Path $p.InstallLocation 'MOTW.exe'
    Say "  MOTW.exe present: $(Test-Path $exe)"
}

Say "`n--- Classic (non-Store) right-click entry"
Say "HKCU *\shell\MOTW exists: $(Test-Path 'HKCU:\Software\Classes\*\shell\MOTW')"

Say "`n--- Packaged COM registration"
Say "ClassIndex entry: $(Test-Path "Registry::HKEY_CLASSES_ROOT\PackagedCom\ClassIndex\{$clsid}")"
try {
    $t = [Type]::GetTypeFromCLSID([Guid]$clsid)
    $o = [Activator]::CreateInstance($t)
    Say "COM activation: OK"
    [Runtime.InteropServices.Marshal]::ReleaseComObject($o) | Out-Null
} catch {
    $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }
    Say ("COM activation FAILED: 0x{0:X8} {1}" -f $e.HResult, $e.Message)
}

Say "`n--- Recent package deployment errors"
try {
    Get-WinEvent -LogName 'Microsoft-Windows-AppXDeploymentServer/Operational' -MaxEvents 200 -ErrorAction Stop |
        Where-Object { $_.Level -le 2 } | Select-Object -First 5 |
        ForEach-Object { Say ("{0}  {1}" -f $_.TimeCreated, ($_.Message -replace '\s+', ' ')) }
} catch { Say "Could not read the deployment log: $($_.Exception.Message)" }

Say "`n--- Recent COM / DLL host errors"
try {
    Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Level = 2; StartTime = (Get-Date).AddHours(-3) } -MaxEvents 50 -ErrorAction Stop |
        Where-Object { $_.Message -match 'MotwShell|dllhost|9F741D42' } | Select-Object -First 5 |
        ForEach-Object { Say ("{0}  {1}" -f $_.TimeCreated, ($_.Message -replace '\s+', ' ')) }
} catch { Say "(none)" }

try { Set-Clipboard -Value ($out -join "`r`n"); Write-Host "`nCopied to the clipboard - paste it into the chat." -ForegroundColor Green } catch { }
