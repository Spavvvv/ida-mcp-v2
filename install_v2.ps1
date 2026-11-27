[CmdletBinding()]
param(
    [string] $StockVenv = (Join-Path (Split-Path -Parent $PSScriptRoot) 'ida-mcp-venv2'),
    [string] $Destination = (Join-Path (Split-Path -Parent $PSScriptRoot) 'ida-mcp-v2-copy')
)

$ErrorActionPreference = 'Stop'
$Python = (Resolve-Path -LiteralPath (Join-Path $StockVenv 'Scripts\python.exe')).Path
$Destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Destination)
$Package = Join-Path $Destination 'ida_mcp_v2'
if (Test-Path -LiteralPath $Package) {
    throw "Expected a fresh package destination. Path already exists: $Package"
}

& $Python -c "from importlib.metadata import version; from importlib.util import find_spec; raise SystemExit(not (version('ida-pro-mcp') == '2.0.0' and find_spec('idapro')))"
if ($LASTEXITCODE -ne 0) { throw 'The stock environment must provide ida-pro-mcp 2.0.0 and idapro.' }

[void] [System.IO.Directory]::CreateDirectory($Package)
Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'ida_mcp_v2') -File -Filter '*.py' | ForEach-Object {
    Copy-Item -LiteralPath $_.FullName -Destination $Package
}

$PreviousPythonPath = $env:PYTHONPATH
try {
    $env:PYTHONPATH = if ($PreviousPythonPath) { "$Destination;$PreviousPythonPath" } else { $Destination }
    & $Python -B -m ida_mcp_v2 --help
    if ($LASTEXITCODE -ne 0) { throw "Extension help check failed (exit $LASTEXITCODE)." }
}
finally {
    $env:PYTHONPATH = $PreviousPythonPath
}

Write-Output "Copied package: $Package"
Write-Output "Python: $Python"
Write-Output "Set PYTHONPATH to $Destination for the v2 client entry."
