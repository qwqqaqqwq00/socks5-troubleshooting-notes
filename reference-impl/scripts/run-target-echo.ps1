#!/usr/bin/env pwsh
# Run the in-process target echo server.
# Usage: ./scripts/run-target-echo.ps1 -ListenPort 9999

param(
    [string]$ListenAddr = "127.0.0.1",
    [int]$ListenPort = 9999
)

$ErrorActionPreference = "Stop"
Push-Location "$PSScriptRoot\.."
$env:PYTHONPATH = "$PSScriptRoot\.."
python -m python.target_echo.server
Pop-Location