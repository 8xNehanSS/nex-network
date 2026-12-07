# Builds NexNetwork into build\bin.
#
#   .\build.ps1            windowed release build
#   .\build.ps1 -Test      run vet and the test suite first
#   .\build.ps1 -Console   keep a console window (useful with --web)
param([switch]$Test, [switch]$Console)

$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

function Invoke-Step([string]$Label, [scriptblock]$Command) {
    Write-Host "==> $Label"
    & $Command
    if ($LASTEXITCODE -ne 0) { throw "$Label failed (exit code $LASTEXITCODE)" }
}

if ($Test) {
    Invoke-Step 'go vet' { go vet ./... }
    Invoke-Step 'go test' { go test ./... }
}

$ldflags = '-s -w'
if (-not $Console) { $ldflags = "-H windowsgui $ldflags" }
$out = 'build\bin\NexNetwork.exe'
Invoke-Step "build $out" { go build -tags desktop,production -trimpath -ldflags $ldflags -o $out . }
Write-Host "Built $out"
