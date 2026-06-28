#!/usr/bin/env pwsh
# Run the channel-back binary (SOCKS5 server that forwards to upstream).
# Usage: ./scripts/run-back.ps1 -ListenPort 9050 -UpstreamHost 127.0.0.1 -UpstreamPort 9999

param(
    [string]$ListenAddr = "127.0.0.1",
    [int]$ListenPort = 9050,
    [string]$UpstreamHost = "127.0.0.1",
    [int]$UpstreamPort = 9999,
    [int]$IdleTimeoutSecs = 60
)

$ErrorActionPreference = "Stop"
$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"

$Bin = "$PSScriptRoot\..\rust\target\debug\socks-channel-service.exe"
if (-not (Test-Path $Bin)) {
    Write-Host "Building channel-back..."
    Push-Location "$PSScriptRoot\..\rust"
    cargo build
    Pop-Location
}

& $Bin back `
    --listen $ListenAddr `
    --port $ListenPort `
    --upstream-host $UpstreamHost `
    --upstream-port-start $UpstreamPort `
    --idle-timeout-secs $IdleTimeoutSecs