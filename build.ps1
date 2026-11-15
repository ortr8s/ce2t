# Build the single-file Windows binary: dist\ce2t.exe.
# Run from any directory:  powershell -ExecutionPolicy Bypass -File build.ps1
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

# Native commands do not raise on failure, so each exit code is checked by hand.
function Invoke-Step {
    $command, $arguments = $args
    & $command @arguments
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

if (-not (Test-Path .venv)) { Invoke-Step python -m venv .venv }
$python = Join-Path .venv "Scripts\python.exe"

Invoke-Step $python -m pip install --quiet -e ".[build]"
Invoke-Step $python -m PyInstaller --clean --noconfirm ce2t.spec
Write-Host "Built dist\ce2t.exe"
