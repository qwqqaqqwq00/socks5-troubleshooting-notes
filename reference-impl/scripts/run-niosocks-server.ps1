#!/usr/bin/env pwsh
# Run the in-process SOCKS5 server (no TLS, used as an alternative to channel-back).
# Usage: ./scripts/run-niosocks-server.ps1 -ListenPort 1080

param(
    [string]$ListenAddr = "127.0.0.1",
    [int]$ListenPort = 1080
)

$ErrorActionPreference = "Stop"
Push-Location "$PSScriptRoot\.."
$env:PYTHONPATH = "$PSScriptRoot\.."
python -m python.niosocks_server.server
Pop-Location