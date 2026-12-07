# Builds NexNetwork into build\bin.
#
#   .\build.ps1            windowed release build
#   .\build.ps1 -Test      run vet and the test suite first
#   .\build.ps1 -Console   keep a console window (useful with --web)
#
# The interface is built first, because go build embeds frontend\dist: npm ci
# runs when the dependencies are missing or package-lock.json has changed.
param([switch]$Test, [switch]$Console)

$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

function Invoke-Step([string]$Label, [scriptblock]$Command) {
    Write-Host "==> $Label"
    & $Command
    if ($LASTEXITCODE -ne 0) { throw "$Label failed (exit code $LASTEXITCODE)" }
}

# npm.cmd rather than npm, which can resolve to a script the execution policy blocks.
if (-not (Get-Command npm.cmd -ErrorAction SilentlyContinue)) {
    throw 'npm was not found. Install Node.js 20.19+ or 22.12+ to build the interface.'
}
Push-Location frontend
try {
    $installed = 'node_modules\.package-lock.json'
    if (-not (Test-Path $installed) -or
        (Get-Item package-lock.json).LastWriteTimeUtc -gt (Get-Item $installed).LastWriteTimeUtc) {
        Invoke-Step 'npm ci' { npm.cmd ci --no-audit --no-fund }
    }
    Invoke-Step 'build the interface' { npm.cmd run build }
}
finally {
    Pop-Location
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
