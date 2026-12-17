# Panopotes Windows Installer
# Run in PowerShell: .\install.ps1
$ErrorActionPreference = "Stop"

Write-Host "Installing Panopotes..." -ForegroundColor Cyan
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Proto = Join-Path $Root "prototype"
$Venv = Join-Path $Proto ".venv"

if (-not (Test-Path $Venv)) {
    py -m venv $Venv
}

$Py = Join-Path $Venv "Scripts\python.exe"
& $Py -m pip install --upgrade pip -q
& $Py -m pip install -r (Join-Path $Proto "requirements.txt") -q

Write-Host ""
Write-Host "Panopotes installed!" -ForegroundColor Green
Write-Host "Run it anytime with:" -ForegroundColor Yellow
Write-Host "  $Py $Proto\panopotes.py" -ForegroundColor White
