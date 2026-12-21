# LAN benchmark for milestone 04 on Windows (see scripts/bench-lan.sh for
# the steps on both machines; start target\release\hopdird.exe run, or
# hopdir service install, on both first).
#
#   scripts\bench-lan.ps1 prepare C:\bench-folder
#   scripts\bench-lan.ps1 run owner C:\scratch
param(
    [Parameter(Mandatory)][ValidateSet('prepare', 'run')][string]$Mode,
    [Parameter(Mandatory)][string]$Arg1,
    [string]$Arg2
)
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
cargo build --release -q -p hopdir-cli -p hopdir-daemon
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$hopdir = Join-Path $PWD 'target\release\hopdir.exe'

function Write-Random([string]$Path, [long]$Bytes) {
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $buf = New-Object byte[] ([Math]::Min($Bytes, 4MB))
    $f = [System.IO.File]::Create($Path)
    try {
        $left = $Bytes
        while ($left -gt 0) {
            $n = [int][Math]::Min($left, $buf.Length)
            $rng.GetBytes($buf)
            $f.Write($buf, 0, $n)
            $left -= $n
        }
    } finally { $f.Dispose() }
}

if ($Mode -eq 'prepare') {
    $dir = $Arg1
    New-Item -ItemType Directory -Force "$dir\many", "$dir\small" | Out-Null
    Write-Host "writing $dir\big-4g.bin (4 GiB)..."
    Write-Random "$dir\big-4g.bin" 4GB
    Write-Host "writing $dir\many (10,000 entries in one folder)..."
    0..9999 | ForEach-Object { [System.IO.File]::Create(('{0}\many\f{1:D4}' -f $dir, $_)).Dispose() }
    Write-Host "writing $dir\small (10,000 files of 4-100 KB in 200 folders)..."
    foreach ($d in 0..199) {
        $sub = '{0}\small\d{1:D3}' -f $dir, $d
        New-Item -ItemType Directory -Force $sub | Out-Null
        foreach ($i in 0..49) { Write-Random ('{0}\f{1:D2}' -f $sub, $i) ((Get-Random -Minimum 4 -Maximum 101) * 1KB) }
    }
    Write-Host "done. Now, with hopdird running: hopdir share $dir --name bench"
    exit 0
}

$device = $Arg1
$scratch = $Arg2
if (-not $scratch) { throw 'run needs a device name and a scratch folder' }
New-Item -ItemType Directory -Force $scratch | Out-Null
Write-Host "== listing $device/bench/many (3 runs)"
1..3 | ForEach-Object { & $hopdir ls --timing "$device/bench/many" | Out-Null }
Write-Host '== copying big-4g.bin (2 runs)'
1..2 | ForEach-Object {
    Remove-Item -Force -ErrorAction SilentlyContinue "$scratch\big-4g.bin"
    & $hopdir cp --no-resume --json "$device/bench/big-4g.bin" "$scratch\" | Select-String '"(bytes|seconds|mb_per_s)"'
}
Write-Host '== copying the small-files tree'
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue "$scratch\small"
& $hopdir cp -r --no-resume --json "$device/bench/small" "$scratch\small" | Select-String '"(files|bytes|seconds|mb_per_s)"'
Write-Host '== interrupting a copy after 3 s, then resuming'
Remove-Item -Force -ErrorAction SilentlyContinue "$scratch\big-4g.bin"
$p = Start-Process -FilePath $hopdir -ArgumentList 'cp', "$device/bench/big-4g.bin", "$scratch\" -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 3
Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
& $hopdir cp --json "$device/bench/big-4g.bin" "$scratch\" | Select-String '"(resumed_bytes|seconds|mb_per_s)"'
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue "$scratch\big-4g.bin", "$scratch\small"
