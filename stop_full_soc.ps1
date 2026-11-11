param([string]$Profile = 'default')
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
& "$PSScriptRoot\venv\Scripts\python.exe" -B -m backend.testing.managed stop --profile $Profile
exit $LASTEXITCODE
