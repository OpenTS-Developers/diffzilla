# Configures and builds one CI tree, after checking that the MSVC tools the tests need are present.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Tree,
    [Parameter(Mandatory = $true)][ValidateSet("Debug", "Release")][string]$Configuration,
    [switch]$Gui,
    [switch]$Service,
    [switch]$Mcp,
    [switch]$FaultTests,
    [switch]$Benchmarks,
    [switch]$ReleaseBuild,
    # Build with Ninja through sccache ($env:DIFFZILLA_SCCACHE) instead of Visual Studio projects.
    # sccache can't cache precompiled headers or a shared PDB, so both are off in this mode.
    [switch]$CompilerCache,
    [string]$CMake = "cmake"
)

$ErrorActionPreference = "Stop"
function Get-OnOff([bool]$Value) { if ($Value) { "ON" } else { "OFF" } }
# Resolved now: the compiler environment below puts Visual Studio's own CMake first on PATH.
$CMake = (Get-Command $CMake).Source

$arguments = @(
    "-S", ".", "-B", $Tree,
    "-DBUILD_TESTING=ON",
    "-DDIFFZILLA_RELEASE_BUILD=$(Get-OnOff $ReleaseBuild)",
    "-DDIFFZILLA_BUILD_GUI=$(Get-OnOff $Gui)",
    "-DDIFFZILLA_BUILD_SERVICE=$(Get-OnOff ($Service -or $Mcp))",
    "-DDIFFZILLA_TEST_MCP=$(Get-OnOff $Mcp)",
    "-DDIFFZILLA_FAULT_TESTS=$(Get-OnOff $FaultTests)",
    "-DDIFFZILLA_BUILD_BENCHMARKS=$(Get-OnOff $Benchmarks)",
    # No incremental-link files: they only grow the Debug tree on a one-off build.
    "-DCMAKE_EXE_LINKER_FLAGS_DEBUG=/debug /INCREMENTAL:NO",
    "-DCMAKE_SHARED_LINKER_FLAGS_DEBUG=/debug /INCREMENTAL:NO"
)
if ($CompilerCache) {
    if (-not $env:DIFFZILLA_SCCACHE) { throw "-CompilerCache needs DIFFZILLA_SCCACHE, which the prepare action sets." }
    # Ninja needs the x64 compiler environment; it is loaded into this process only.
    . (Join-Path $PSScriptRoot "msvc-environment.ps1")
    $ninja = (Get-Command ninja.exe).Source
    $arguments += @(
        "-G", "Ninja Multi-Config", "-DCMAKE_MAKE_PROGRAM=$ninja",
        "-DCMAKE_C_COMPILER=cl", "-DCMAKE_CXX_COMPILER=cl",
        "-DCMAKE_C_COMPILER_LAUNCHER=$env:DIFFZILLA_SCCACHE",
        "-DCMAKE_CXX_COMPILER_LAUNCHER=$env:DIFFZILLA_SCCACHE",
        "-DCMAKE_MSVC_DEBUG_INFORMATION_FORMAT=`$<`$<CONFIG:Debug,RelWithDebInfo>:Embedded>",
        "-DDIFFZILLA_PCH=OFF"
    )
    & $env:DIFFZILLA_SCCACHE --zero-stats | Out-Null
} else {
    $arguments += @("-G", "Visual Studio 17 2022", "-A", "x64")
}
if ($Gui) { $arguments += "-DCMAKE_PREFIX_PATH=$env:DIFFZILLA_QT_SDK" }
if ($Mcp) { $arguments += "-DDIFFZILLA_MCP_PYTHON=$env:DIFFZILLA_MCP_PYTHON_PATH" }
& $CMake @arguments
if ($LASTEXITCODE -ne 0) { throw "Configure failed with exit code $LASTEXITCODE." }

# Without the i386 compiler the ground-truth and /bigobj tests are left out without an error.
$cache = Get-Content -LiteralPath (Join-Path $Tree "CMakeCache.txt")
foreach ($tool in @("DIFFZILLA_DUMPBIN", "DIFFZILLA_MSVC_LINK", "DIFFZILLA_MSVC_LIB", "DIFFZILLA_MSVC_CL_X86")) {
    $line = $cache | Where-Object { $_ -match "^$tool(:[A-Z]+)?=" } | Select-Object -First 1
    if (-not $line -or $line -match "NOTFOUND$") { throw "The build did not find $tool." }
    Write-Host $line
}

& $CMake --build $Tree --config $Configuration --parallel 4
$status = $LASTEXITCODE
# Stopping the server prints its hit counts and closes the cache folder before the job saves it.
if ($CompilerCache) { & $env:DIFFZILLA_SCCACHE --stop-server }
Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Used -or $_.Free } |
    ForEach-Object { Write-Host ("Drive {0}: {1:N1} GB used, {2:N1} GB free" -f $_.Name, ($_.Used / 1GB), ($_.Free / 1GB)) }
if ($status -ne 0) { throw "Build failed with exit code $status." }
