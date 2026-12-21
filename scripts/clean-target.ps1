# Deletes old builds of Hopdir's own crates from target\debug and
# target\release. Each version (and some changes) gives them new file
# names, and Cargo never deletes the old ones, so they pile up (gigabytes
# after a day of test versions). Dependencies are never touched, so builds
# stay incremental. Usage: scripts\clean-target.ps1 [-Profile debug|release] [-All]
#   default  delete Hopdir's builds not written for 7 days (check.ps1 runs this)
#   -All     delete all of Hopdir's builds in the profile (they are rebuilt;
#            windows-installer.ps1 runs this for release, whose version changes)
# Works in Windows PowerShell 5.1 and PowerShell 7+. Keep this file ASCII-only.
param([ValidateSet('debug', 'release')][string[]]$Profile = @('debug', 'release'), [switch]$All)

$target = Join-Path (Join-Path $PSScriptRoot '..') 'target'
$cutoff = if ($All) { [datetime]::MaxValue } else { (Get-Date).AddDays(-7) }
$freed = 0
foreach ($p in $Profile) {
    $dir = Join-Path $target $p
    if (-not (Test-Path $dir)) { continue }
    $old = @(Get-ChildItem (Join-Path $dir 'deps') -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '^(lib)?hopdir[_-]' -and $_.LastWriteTime -lt $cutoff })
    $old += @(Get-ChildItem (Join-Path $dir '.fingerprint'), (Join-Path $dir 'build'), (Join-Path $dir 'incremental') -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '^hopdir[_-]' -and $_.LastWriteTime -lt $cutoff })
    foreach ($item in $old) {
        if ($item.PSIsContainer) {
            $freed += (Get-ChildItem $item.FullName -Recurse -File -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum
        } else {
            $freed += $item.Length
        }
        Remove-Item $item.FullName -Recurse -Force -ErrorAction SilentlyContinue
    }
}
if ($freed -gt 0) { Write-Host ('clean-target: freed {0:N1} GB of old Hopdir builds' -f ($freed / 1GB)) }
