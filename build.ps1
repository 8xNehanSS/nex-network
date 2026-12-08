# Builds NexNetwork into build\bin.
#
#   .\build.ps1                  windowed release build
#   .\build.ps1 -Test            check formatting, run vet and the test suite first
#   .\build.ps1 -Console         keep a console window (useful with --web)
#   .\build.ps1 -Version 1.2.0   stamp this version; by default it comes from
#                                git describe (the latest v* tag, or the commit)
#   .\build.ps1 -Package         also write the release files to build\release:
#                                a zip, the exe and SHA256SUMS.txt
#
# The interface is built first, because go build embeds frontend\dist: npm ci
# runs when the dependencies are missing or package-lock.json has changed.
param([switch]$Test, [switch]$Console, [string]$Version, [switch]$Package)

$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

function Invoke-Step([string]$Label, [scriptblock]$Command) {
    Write-Host "==> $Label"
    & $Command
    if ($LASTEXITCODE -ne 0) { throw "$Label failed (exit code $LASTEXITCODE)" }
}

# The version of this checkout: v1.2.0 on a tag, v1.2.0-3-gabc1234 after it,
# the commit hash before the first tag, with -dirty for uncommitted changes.
function Get-GitVersion {
    if (-not (Get-Command git -ErrorAction SilentlyContinue)) { return 'dev' }
    $ErrorActionPreference = 'Continue'
    $described = & git describe --tags --always --dirty --match 'v[0-9]*' 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $described) { return 'dev' }
    return "$described".Trim().TrimStart('v')
}

if ($Package -and $Console) { throw 'A release package is a windowed build: leave out -Console.' }
if (-not $Version) { $Version = Get-GitVersion }
if ($Version -notmatch '^[0-9A-Za-z][0-9A-Za-z.+-]*$') {
    throw "Version '$Version' may only contain letters, digits, '.', '+' and '-'."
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
    Write-Host '==> gofmt'
    $goFiles = @(git ls-files '*.go')
    if ($LASTEXITCODE -ne 0) { throw 'gofmt needs git to list the Go files.' }
    $unformatted = @(gofmt -l $goFiles)
    if ($LASTEXITCODE -ne 0) { throw 'gofmt failed.' }
    if ($unformatted.Count) { throw "Not gofmt-formatted (run gofmt -w): $($unformatted -join ', ')" }
    Invoke-Step 'go vet' { go vet ./... }
    Invoke-Step 'go test' { go test ./... }
}

$ldflags = "-s -w -X main.Version=$Version"
if (-not $Console) { $ldflags = "-H windowsgui $ldflags" }
$out = 'build\bin\NexNetwork.exe'
Invoke-Step "build $out" { go build -tags desktop,production -trimpath -ldflags $ldflags -o $out . }
Write-Host "Built $out (version $Version)"

if ($Package) {
    $release = 'build\release'
    $name = "NexNetwork-$Version-windows-amd64"
    if (Test-Path $release) { Remove-Item $release -Recurse -Force }
    New-Item -ItemType Directory $release | Out-Null
    # Entries are named by hand: Compress-Archive and CreateFromDirectory in
    # Windows PowerShell write backslashes, which other unzip tools do not
    # read as folders.
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::Open((Join-Path (Resolve-Path $release) "$name.zip"), 'Create')
    try {
        foreach ($file in @(@($out, 'NexNetwork.exe'), @('README.md', 'README.md'))) {
            $null = [IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                $zip, (Resolve-Path $file[0]).Path, "$name/$($file[1])", 'Optimal')
        }
    }
    finally {
        $zip.Dispose()
    }
    Copy-Item $out (Join-Path $release "$name.exe")
    $sums = Get-ChildItem $release -File | Sort-Object Name | ForEach-Object {
        '{0}  {1}' -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.Name
    }
    Set-Content -Path (Join-Path $release 'SHA256SUMS.txt') -Value $sums -Encoding Ascii
    Write-Host "Packaged $name in $release"
}
