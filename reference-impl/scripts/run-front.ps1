#!/usr/bin/env pwsh
# Run the channel-front binary (TLS terminator + SOCKS5 client to back).
# Usage: ./scripts/run-front.ps1 -ListenPort 7443 -BackAddr 127.0.0.1:9050

param(
    [string]$ListenAddr = "127.0.0.1",
    [int]$ListenPort = 7443,
    [string]$BackAddr = "127.0.0.1:9050",
    [string]$CertPath = "$PSScriptRoot\..\tests\certs\channel.pem",
    [string]$KeyPath = "$PSScriptRoot\..\tests\certs\channel.key",
    [int]$IdleTimeoutSecs = 60
)

$ErrorActionPreference = "Stop"
$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"

$CertPath = (Resolve-Path $CertPath -ErrorAction SilentlyContinue) ?? $CertPath
$KeyPath = (Resolve-Path $KeyPath -ErrorAction SilentlyContinue) ?? $KeyPath

$Bin = "$PSScriptRoot\..\rust\target\debug\socks-channel-service.exe"
if (-not (Test-Path $Bin)) {
    Write-Host "Building channel-front..."
    Push-Location "$PSScriptRoot\..\rust"
    cargo build
    Pop-Location
}

& $Bin front `
    --listen $ListenAddr `
    --port $ListenPort `
    --tls-cert $CertPath `
    --tls-key $KeyPath `
    --back-addr $BackAddr `
    --idle-timeout-secs $IdleTimeoutSecs