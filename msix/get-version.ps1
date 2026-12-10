# Prints the version from package-identity.json. -Short gives Major.Minor.Build (for the installer).
param([switch]$Short)
try {
    $v = [version]((Get-Content (Join-Path $PSScriptRoot 'package-identity.json') -Raw | ConvertFrom-Json).Version)
    if ($Short) { '{0}.{1}.{2}' -f $v.Major, $v.Minor, $v.Build } else { '{0}.{1}.{2}.{3}' -f $v.Major, $v.Minor, $v.Build, [Math]::Max(0, $v.Revision) }
} catch { if ($Short) { '1.0.0' } else { '1.0.0.0' } }
