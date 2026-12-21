# Points git at the repository's hooks in .githooks/ (pre-commit runs scripts\check.ps1).
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
git config core.hooksPath .githooks
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host 'Git hooks installed (core.hooksPath = .githooks).'
