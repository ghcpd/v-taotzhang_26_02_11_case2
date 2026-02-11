Write-Host "Running tests (pytest)..."
python -m pytest testcase -q
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host "All tests passed."