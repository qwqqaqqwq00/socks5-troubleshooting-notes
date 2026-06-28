#!/usr/bin/env pwsh
# End-to-end demo: start target echo + channel-back + channel-front, then run
# connectivity_check() through the chain.
#
# Usage:
#   cd reference-impl
#   ./scripts/e2e-demo.ps1

$ErrorActionPreference = "Stop"
$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"

$Repo = Resolve-Path "$PSScriptRoot\.."
$LogDir = "$Repo\tests\.demo_logs"
New-Item -ItemType Directory -Path $LogDir -Force | Out-Null

function Get-FreePort {
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $port = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
    $listener.Stop()
    return $port
}

$TargetPort = Get-FreePort
$BackPort = Get-FreePort
$FrontPort = Get-FreePort

Write-Host "Starting target_echo on 127.0.0.1:$TargetPort"
$target = Start-Process -FilePath "python" `
    -ArgumentList @("-m", "python.target_echo.server") `
    -WorkingDirectory $Repo `
    -RedirectStandardOutput "$LogDir\target.log" `
    -RedirectStandardError "$LogDir\target.err" `
    -PassThru -NoNewWindow
Start-Sleep -Milliseconds 300

Write-Host "Starting channel-back on 127.0.0.1:$BackPort"
$Bin = "$Repo\rust\target\debug\socks-channel-service.exe"
if (-not (Test-Path $Bin)) {
    Push-Location "$Repo\rust"
    cargo build
    Pop-Location
}
$back = Start-Process -FilePath $Bin `
    -ArgumentList @("back", "--listen", "127.0.0.1", "--port", "$BackPort",
        "--upstream-host", "127.0.0.1", "--upstream-port-start", "$TargetPort",
        "--idle-timeout-secs", "30") `
    -WorkingDirectory $Repo `
    -RedirectStandardOutput "$LogDir\back.log" `
    -RedirectStandardError "$LogDir\back.err" `
    -PassThru -NoNewWindow
Start-Sleep -Milliseconds 800

Write-Host "Starting channel-front on 127.0.0.1:$FrontPort"
$front = Start-Process -FilePath $Bin `
    -ArgumentList @("front", "--listen", "127.0.0.1", "--port", "$FrontPort",
        "--tls-cert", "$Repo\tests\certs\channel.pem",
        "--tls-key", "$Repo\tests\certs\channel.key",
        "--back-addr", "127.0.0.1:$BackPort",
        "--idle-timeout-secs", "30") `
    -WorkingDirectory $Repo `
    -RedirectStandardOutput "$LogDir\front.log" `
    -RedirectStandardError "$LogDir\front.err" `
    -PassThru -NoNewWindow
Start-Sleep -Milliseconds 800

try {
    Write-Host "Running connectivity_check() through the chain..."
    Push-Location $Repo
    $env:PYTHONPATH = "$Repo"
    python -c @"
import asyncio
from python.niosocks_client.connectivity import connectivity_check

async def main():
    sent, recv = await connectivity_check(
        '127.0.0.1', $FrontPort, '127.0.0.1', $TargetPort,
        probe=b'hello-demo\n',
        tls=True, tls_server_name='localhost',
        idle_timeout=5.0,
    )
    print('SENT:', sent)
    print('RECV:', recv)
    print('OK')

asyncio.run(main())
"@
    Pop-Location
} finally {
    Write-Host "Stopping processes..."
    foreach ($p in @($front, $back, $target)) {
        if ($p -and -not $p.HasExited) {
            Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        }
    }
}

Write-Host "Logs in $LogDir"