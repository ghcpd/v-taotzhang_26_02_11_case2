# One-click test runner for Windows PowerShell
$PSScriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Definition
$env:PYTHONPATH = Join-Path $PSScriptRoot "src"
pytest -q $PSScriptRoot\testcase
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
