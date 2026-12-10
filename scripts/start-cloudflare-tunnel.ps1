<#
.SYNOPSIS
    Starts HV-Travel Node.js (loopback-only 127.0.0.1:3000) and exposes it via Cloudflare Tunnel.
.EXAMPLE
    .\scripts\start-cloudflare-tunnel.ps1 -Token "<CLOUDFLARE_TUNNEL_TOKEN>"
    .\scripts\start-cloudflare-tunnel.ps1 -TunnelName "hv-travel"
    npm run tunnel:start   # Production origin behind Cloudflare Tunnel
    npm run tunnel:dev     # Auto-reload Node.js (src/) while keeping Cloudflare Tunnel alive
#>
[CmdletBinding()]
param(
    [string]$Token = "",
    [string]$TunnelName = "",
    [int]$Port = 3000,
    [Alias("Reload")]
    [switch]$Watch
)

$ErrorActionPreference = "Stop"
$projectDir = Split-Path -Parent $PSScriptRoot
$envFile = Join-Path $projectDir ".env"

if (-not (Get-Command cloudflared -ErrorAction SilentlyContinue)) {
    Write-Host "[ERROR] cloudflared chưa được cài đặt. Cài nhanh bằng: winget install --id Cloudflare.cloudflared" -ForegroundColor Red
    exit 1
}

# Read CLOUDFLARE_TUNNEL_TOKEN from .env if not provided via CLI
if (-not $Token -and -not $TunnelName -and (Test-Path $envFile)) {
    foreach ($line in Get-Content $envFile) {
        if ($line -match '^\s*CLOUDFLARE_TUNNEL_TOKEN\s*=\s*(.+)$') {
            $Token = $Matches[1].Trim().Trim('"').Trim("'")
        }
    }
}

if (-not $Token -and -not $TunnelName) {
    Write-Host "[ERROR] Vui lòng truyền -Token '<token>' (hoặc điền CLOUDFLARE_TUNNEL_TOKEN trong .env), hoặc truyền -TunnelName '<tên-tunnel>'." -ForegroundColor Red
    Write-Host "Xem hướng dẫn chi tiết tại: docs/CLOUDFLARE_TUNNEL_WINDOWS.md" -ForegroundColor Yellow
    exit 1
}

Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host " HV-Travel Node.js — Cloudflare Tunnel Zero-Trust Origin Launcher" -ForegroundColor Cyan
Write-Host "==================================================================" -ForegroundColor Cyan

# Prepare hardened production environment (loopback-only origin behind Cloudflare WAF & Anti-DDoS)
$env:NODE_ENV = "production"
$env:HOST = "127.0.0.1"
$env:PORT = "$Port"
$env:TRUST_CLOUDFLARE = "true"
$env:CLOUDFLARE_TUNNEL = "true"
$env:FORCE_HTTPS = "true"
if ($Watch) {
    $env:HV_WATCH_RELOAD = "true"
}

if ($Watch) {
    Write-Host "[1/2] Starting HV-Travel Node.js in WATCH AUTO-RELOAD mode on http://127.0.0.1:$Port (Tunnel stays alive on code edits)..." -ForegroundColor Green
    Write-Host "      Tip: Chỉnh sửa .js/.ejs trong src/ sẽ tự reload sau ~0.5s. Nếu sửa class Tailwind mới, chạy thêm: npm.cmd run build:css" -ForegroundColor Yellow
    $nodeProc = Start-Process -FilePath "node" -ArgumentList @("--watch", "--watch-path=src", "--watch-path=public", "src/server.js") -WorkingDirectory $projectDir -PassThru -NoNewWindow
} else {
    Write-Host "[1/2] Starting HV-Travel Node.js on http://127.0.0.1:$Port (NODE_ENV=production, TRUST_CLOUDFLARE=true)..." -ForegroundColor Green
    $nodeProc = Start-Process -FilePath "node" -ArgumentList "src/server.js" -WorkingDirectory $projectDir -PassThru -NoNewWindow
}

try {
    # Wait up to 20s for /api/ping to respond HTTP 200
    $ready = $false
    for ($i = 0; $i -lt 40; $i++) {
        if ($nodeProc.HasExited) {
            throw "Node.js server exited prematurely with code $($nodeProc.ExitCode)."
        }
        try {
            $resp = Invoke-WebRequest -Uri "http://127.0.0.1:$Port/api/ping" -UseBasicParsing -TimeoutSec 2
            if ($resp.StatusCode -eq 200) {
                $ready = $true
                break
            }
        } catch {
            Start-Sleep -Milliseconds 500
        }
    }

    if (-not $ready) {
        throw "Node.js server did not respond on http://127.0.0.1:$Port/api/ping within 20s."
    }

    Write-Host "[2/2] Node.js is READY. Launching Cloudflare Tunnel (Press Ctrl+C to stop both)..." -ForegroundColor Green
    if ($Token) {
        & cloudflared tunnel --no-autoupdate run --token $Token
    } else {
        & cloudflared tunnel --no-autoupdate run $TunnelName
    }
} finally {
    if ($nodeProc -and -not $nodeProc.HasExited) {
        Write-Host "`nStopping HV-Travel Node.js server (PID $($nodeProc.Id))..." -ForegroundColor Yellow
        Stop-Process -Id $nodeProc.Id -Force -ErrorAction SilentlyContinue
    }
}
