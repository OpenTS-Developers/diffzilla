# Runs one CI tree's tests in passes and fails if any pass fails. GUI and MCP cases wait on worker
# threads and replies with fixed deadlines, and cases labelled serial have fixture timing of their
# own, so those run one at a time after the rest.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Tree,
    [Parameter(Mandatory = $true)][ValidateSet("Debug", "Release")][string]$Configuration,
    # A CTest label pattern to leave out, such as timing|scale.
    [string]$ExcludeLabels = "timing",
    [string]$Throttled = "^(gui_|mcp_)",
    [int]$ThrottledJobs = 1
)

$ErrorActionPreference = "Stop"
# A Ninja tree has no compiler environment of its own, and test_registration configures and
# builds a project with the same generator.
$cache = Get-Content -LiteralPath (Join-Path $Tree "CMakeCache.txt")
if ($cache -match '^CMAKE_GENERATOR:INTERNAL=Ninja') { . (Join-Path $PSScriptRoot "msvc-environment.ps1") }

$logs = Join-Path $Tree "Testing"
New-Item -ItemType Directory -Force -Path $logs | Out-Null
$common = @("--test-dir", $Tree, "-C", $Configuration, "--output-on-failure")

ctest @common -LE "$ExcludeLabels|serial" --no-tests=error -j 4 -E $Throttled --output-log (Join-Path $logs "main.log")
$main = $LASTEXITCODE
# A tree without GUI or MCP has no throttled cases, which is not an error here.
ctest @common -LE "$ExcludeLabels|serial" --no-tests=ignore -j $ThrottledJobs -R $Throttled --output-log (Join-Path $logs "throttled.log")
$throttledStatus = $LASTEXITCODE
ctest @common -LE $ExcludeLabels -L serial --no-tests=ignore -j 1 --output-log (Join-Path $logs "serial.log")
$serial = $LASTEXITCODE
if ($main -ne 0 -or $throttledStatus -ne 0 -or $serial -ne 0) {
    throw "Tests failed: main pass exit $main, throttled pass exit $throttledStatus, serial pass exit $serial."
}
