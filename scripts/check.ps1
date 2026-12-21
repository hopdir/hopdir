# Local quality gate (ADR 0014, ADR 0015, ADR 0084). The pre-commit hook runs
# it as it is: rustfmt and clippy for this computer, or nothing when only
# docs changed. Usage: scripts\check.ps1 [-All] [-Tests] [-Cross] [-Full]
#   -All    run every step whatever changed
#   -Tests  also run the tests for this computer
#   -Cross  also lint the other desktop targets (Windows, Linux, macOS)
#   -Full   -All and -Tests: run it before sending a change
# Works in Windows PowerShell 5.1 and PowerShell 7+. Keep this file ASCII-only.
# -Fast is accepted and ignored: skipping the cross-target pass is the default now.
param([switch]$All, [switch]$Tests, [switch]$Cross, [switch]$Full, [switch]$Fast)
if ($Full) { $All = $true; $Tests = $true }

$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
# Old builds of Hopdir's own crates (not written for 7 days) out of target.
& (Join-Path $PSScriptRoot 'clean-target.ps1')

# Every target we ship desktop binaries for; must match rust-toolchain.toml.
$Targets = @('x86_64-unknown-linux-gnu', 'x86_64-pc-windows-msvc', 'aarch64-apple-darwin')

function Invoke-Step {
    param([string]$Title, [string[]]$Command)
    Write-Host ''
    Write-Host "==> $Title"
    $exe = $Command[0]
    $rest = @()
    if ($Command.Length -gt 1) { $rest = $Command[1..($Command.Length - 1)] }
    & $exe @rest
    if ($LASTEXITCODE -ne 0) {
        Write-Host ''
        Write-Host "FAILED: $Title" -ForegroundColor Red
        exit $LASTEXITCODE
    }
}

# C toolchain for the cross-target pass (ADR 0016): clang plus llvm-ar, with the
# stub headers in scripts\cross-check\include. Override with HOPDIR_CROSS_CC /
# HOPDIR_CROSS_AR if your clang or llvm-ar has another name or path.
function Find-Tool {
    param([string]$Override, [string[]]$Names)
    if ($Override) { return $Override }
    foreach ($n in $Names) {
        $cmd = Get-Command $n -ErrorAction SilentlyContinue
        if ($cmd) { return $cmd.Source }
    }
    $dirs = @("$env:ProgramFiles\LLVM\bin", '/opt/homebrew/opt/llvm/bin', '/usr/local/opt/llvm/bin')
    foreach ($d in $dirs) {
        foreach ($n in $Names) {
            foreach ($ext in @('.exe', '')) {
                $p = Join-Path $d ($n + $ext)
                if (Test-Path $p) { return $p }
            }
        }
    }
    return $null
}

function Set-CrossC {
    param([string]$Target, [string]$Cc, [string]$Ar)
    $var = $Target.Replace('-', '_')
    # Forward slashes: cc-rs parses the flags shell-style, where a backslash escapes.
    $inc = (Join-Path (Get-Location) 'scripts/cross-check/include').Replace('\', '/')
    Set-Item -Path "Env:CC_$var" -Value $Cc
    Set-Item -Path "Env:AR_$var" -Value $Ar
    Set-Item -Path "Env:CFLAGS_$var" -Value "-nostdlibinc -isystem `"$inc`""
}

# Shell-style parsing of CFLAGS for the cross-target pass. Set for every step:
# C build scripts (ring, zstd-sys) rerun when it changes, so setting it only for
# the cross pass rebuilt them, and everything above them, on every run.
$env:CC_SHELL_ESCAPED_FLAGS = '1'
$hostLine = rustc -vV | Where-Object { $_ -like 'host: *' }
$hostTarget = $hostLine.Substring(6).Trim()

# What to check: Rust, unless only docs changed. A clean tree checks everything.
$rust = $false
$changed = @(git diff --name-only HEAD 2>$null) + @(git ls-files --others --exclude-standard 2>$null) |
    Where-Object { $_ } | Sort-Object -Unique
if (-not $changed) { $All = $true }
if (-not $All) {
    foreach ($f in $changed) {
        if ($f -like 'docs/*' -or $f -like '*.md' -or $f -like 'LICENSE*') { }
        else { $rust = $true }
    }
}
if ($All) { $rust = $true }

if (-not $rust) {
    Write-Host ''
    Write-Host 'All checks passed.' -ForegroundColor Green
    exit 0
}
Invoke-Step 'rustfmt' @('cargo', 'fmt', '--all', '--', '--check')
Invoke-Step "clippy (host: $hostTarget)" @('cargo', 'clippy', '--workspace', '--all-targets', '--locked', '--', '-D', 'warnings')
# The test programs run side by side (scripts/run-tests.mjs); many of them wait
# on real timers, so one after another took several times longer.
if ($Tests) { Invoke-Step 'tests' @('node', 'scripts/run-tests.mjs') }

if ($Cross) {
    $crossCc = Find-Tool $env:HOPDIR_CROSS_CC @('clang')
    $crossAr = Find-Tool $env:HOPDIR_CROSS_AR @('llvm-ar')
    if (-not $crossCc -or -not $crossAr) {
        Write-Host 'clang and llvm-ar are needed for the cross-target pass (see CONTRIBUTING.md).' -ForegroundColor Red
        exit 1
    }
    foreach ($t in $Targets) {
        if ($t -eq $hostTarget) { continue }
        Set-CrossC $t $crossCc $crossAr
        # hopdir-server is checked on the host only: SQLite's C source cannot be
        # built against the stub headers, and the server runs on Linux (ADR 0025).
        # The cfg drops the core test that embeds it.
        $oldFlags = $env:RUSTFLAGS
        $env:RUSTFLAGS = "$oldFlags --cfg hopdir_cross_check".Trim()
        $cmd = @('cargo', 'clippy', '--workspace', '--exclude', 'hopdir-coordinator')
        $cmd += @('--all-targets', '--locked', '--target', $t, '--', '-D', 'warnings')
        try {
            Invoke-Step "clippy (cross-target check: $t)" $cmd
        } finally {
            $env:RUSTFLAGS = $oldFlags
        }
    }
}

Write-Host ''
Write-Host 'All checks passed.' -ForegroundColor Green
