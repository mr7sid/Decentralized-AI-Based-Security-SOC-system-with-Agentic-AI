param([string]$Profile = 'default', [switch]$Capture,
      [int]$BasePort = 5000, [int]$FrontendPort = 5173,
      [string]$Schema = '', [switch]$ManualOnly)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$arguments = @('-B', '-m', 'backend.testing.managed', 'start', '--profile', $Profile)
$arguments += @('--base-port', $BasePort, '--frontend-port', $FrontendPort)
if ($Schema) { $arguments += @('--schema', $Schema) }
if ($ManualOnly) { $arguments += '--manual-only' }
if ($Capture) { $arguments += '--capture' }
& "$PSScriptRoot\venv\Scripts\python.exe" @arguments
exit $LASTEXITCODE
