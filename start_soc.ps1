
$ErrorActionPreference = "Stop"

$Project = "D:\Fyp"
$Python = "$Project\venv\Scripts\python.exe"
$Frontend = "$Project\frontend"
$LogDir = "$Project\logs\startup"
$PidFile = "$LogDir\processes.json"
$Database = "fyp_soc_phase6c_20261025_173838_02034dc7"

New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
Set-Location $Project

# Database configuration
$env:DB_HOST = "127.0.0.1"
$env:DB_PORT = "5432"
$env:DB_NAME = $Database
$env:FLASK_DEBUG = "0"

Remove-Item Env:PGOPTIONS -ErrorAction SilentlyContinue

# Dashboard configuration
$env:DASHBOARD_FRONTEND_ORIGINS = "http://127.0.0.1:5173"
$env:DASHBOARD_PROBE_TIMEOUT = "0.5"
$env:DASHBOARD_AUTHENTICATION_NODE_HEALTH_URL = "http://127.0.0.1:5002/health"
$env:DASHBOARD_NETWORK_NODE_HEALTH_URL = "http://127.0.0.1:5004/health"
$env:DASHBOARD_WEB_NODE_HEALTH_URL = "http://127.0.0.1:5003/health"

if (-not (Test-Path $Python)) {
    throw "Python virtual environment not found."
}

if (-not (Test-Path "$Frontend\package.json")) {
    throw "Frontend package.json not found."
}

# Confirm the backend resolves to the authorized database.
$verify = "from backend.app import app; from sqlalchemy.engine import make_url; u=make_url(app.config['SQLALCHEMY_DATABASE_URI']); assert (u.host,u.port,u.database)==('127.0.0.1',5432,'$Database'), 'WRONG DATABASE'; print(u.database)"

& $Python -B -c $verify

if ($LASTEXITCODE -ne 0) {
    throw "Database verification failed. Nothing started."
}

Write-Host ""
Write-Host "Starting Decentralized AI SOC System..."
Write-Host "Database: $Database"
Write-Host ""

# Prevent accidental reuse of another process on our ports.
$ports = @(5000, 5002, 5003, 5004, 5173)

foreach ($port in $ports) {
    $listener = Get-NetTCPConnection `
        -LocalPort $port `
        -State Listen `
        -ErrorAction SilentlyContinue

    if ($listener) {
        throw "Port $port is already occupied. Stop the existing service first."
    }
}

if (Test-Path $PidFile) {
    throw "Previous process record exists. Run stop_soc.ps1 first."
}

$Started = @()

function Start-BackgroundService {
    param(
        [string]$Name,
        [string]$Executable,
        [string[]]$Arguments,
        [string]$WorkingDirectory,
        [string]$LogName
    )

    $stdout = "$LogDir\$LogName.out.log"
    $stderr = "$LogDir\$LogName.err.log"

    # Use new log files for this run.
    Remove-Item $stdout, $stderr -ErrorAction SilentlyContinue

    $process = Start-Process `
        -FilePath $Executable `
        -ArgumentList $Arguments `
        -WorkingDirectory $WorkingDirectory `
        -RedirectStandardOutput $stdout `
        -RedirectStandardError $stderr `
        -WindowStyle Hidden `
        -PassThru

    $script:Started += [PSCustomObject]@{
        Name = $Name
        PID = $process.Id
        StartedAt = $process.StartTime.ToString("o")
    }

    # Record PIDs immediately so a partial startup can be stopped.
    $script:Started |
        ConvertTo-Json -Depth 5 |
        Set-Content -Path $PidFile -Encoding UTF8
}

Start-BackgroundService `
    -Name "Central Backend" `
    -Executable $Python `
    -Arguments @("-B", "-m", "flask", "--app", "backend.app", "run", "--host", "127.0.0.1", "--port", "5000", "--no-reload") `
    -WorkingDirectory $Project `
    -LogName "backend"

Start-BackgroundService `
    -Name "Authentication Node" `
    -Executable $Python `
    -Arguments @("-B", "-m", "flask", "--app", "backend.nodes.auth.app", "run", "--host", "127.0.0.1", "--port", "5002", "--no-reload") `
    -WorkingDirectory $Project `
    -LogName "auth"

Start-BackgroundService `
    -Name "Network Node" `
    -Executable $Python `
    -Arguments @("-B", "-m", "flask", "--app", "backend.nodes.network.app", "run", "--host", "127.0.0.1", "--port", "5004", "--no-reload") `
    -WorkingDirectory $Project `
    -LogName "network"

Start-BackgroundService `
    -Name "Web Node" `
    -Executable $Python `
    -Arguments @("-B", "-m", "flask", "--app", "backend.nodes.web.app", "run", "--host", "127.0.0.1", "--port", "5003", "--no-reload") `
    -WorkingDirectory $Project `
    -LogName "web"

# Use cmd.exe to launch npm without a visible terminal.
Start-BackgroundService `
    -Name "React Dashboard" `
    -Executable "cmd.exe" `
    -Arguments @("/d", "/c", "npm.cmd run dev -- --host 127.0.0.1 --port 5173 --strictPort") `
    -WorkingDirectory $Frontend `
    -LogName "frontend"

$Services = @(
    @{ Name = "Central Backend"; Port = 5000; Path = "/ready" },
    @{ Name = "Authentication"; Port = 5002; Path = "/health" },
    @{ Name = "Network"; Port = 5004; Path = "/health" },
    @{ Name = "Web"; Port = 5003; Path = "/health" },
    @{ Name = "Dashboard"; Port = 5173; Path = "/" }
)

$AllReady = $true

foreach ($service in $Services) {
    $ready = $false
    $url = "http://127.0.0.1:$($service.Port)$($service.Path)"

    for ($attempt = 1; $attempt -le 20; $attempt++) {
        try {
            $response = Invoke-WebRequest `
                -Uri $url `
                -UseBasicParsing `
                -TimeoutSec 2

            if ($response.StatusCode -eq 200) {
                if ($service.Name -eq "Central Backend") {
                    $body = $response.Content | ConvertFrom-Json
                    if ($body.status -ne "ready") {
                        throw "Backend not ready"
                    }
                }

                $ready = $true
                break
            }
        }
        catch {
            Start-Sleep -Seconds 1
        }
    }

    if ($ready) {
        Write-Host "[READY] $($service.Name) :$($service.Port)" -ForegroundColor Green
    }
    else {
        Write-Host "[FAILED] $($service.Name) :$($service.Port)" -ForegroundColor Red
        $AllReady = $false
    }
}

Write-Host ""

if ($AllReady) {
    Write-Host "Core SOC services are running." -ForegroundColor Green
    Write-Host "Dashboard: http://127.0.0.1:5173"
    Write-Host "Logs: $LogDir"

    Start-Process "http://127.0.0.1:5173"
}
else {
    Write-Warning "Some services failed. Check logs in $LogDir."
}
