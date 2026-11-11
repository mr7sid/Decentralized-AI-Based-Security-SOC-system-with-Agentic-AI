$Project = "D:\Fyp"
$PidFile = "$Project\logs\startup\processes.json"

if (-not (Test-Path $PidFile)) {
    Write-Host "No recorded SOC processes found."
    exit
}

$services = @(Get-Content $PidFile -Raw | ConvertFrom-Json)

# Handle JSON arrays correctly
if ($services.Count -eq 1 -and $services[0] -is [array]) {
    $services = @($services[0])
}

[array]::Reverse($services)

foreach ($service in $services) {
    $pidValue = [int]$service.PID
    $process = Get-Process -Id $pidValue -ErrorAction SilentlyContinue

    if (-not $process) {
        Write-Host "[STOPPED] $($service.Name) already exited."
        continue
    }

    try {
        $recordedTime = ([datetime]$service.StartedAt).ToUniversalTime()
        $actualTime = $process.StartTime.ToUniversalTime()

        if ([math]::Abs(($actualTime - $recordedTime).TotalSeconds) -gt 2) {
            Write-Warning "PID mismatch for $($service.Name). Skipping."
            continue
        }

        taskkill.exe /PID $pidValue /T /F | Out-Null

        if (Get-Process -Id $pidValue -ErrorAction SilentlyContinue) {
            Write-Warning "Could not stop $($service.Name)."
            continue
        }

        Write-Host "[STOPPED] $($service.Name)" -ForegroundColor Green
    }
    catch {
        Write-Warning "Failed to stop $($service.Name): $_"
    }
}

Remove-Item $PidFile -Force

Write-Host ""
Write-Host "SOC shutdown completed."
Write-Host "PostgreSQL was not stopped."