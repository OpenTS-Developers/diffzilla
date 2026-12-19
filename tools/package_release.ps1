[CmdletBinding()]
param(
    # The build tree's configuration folder, such as build/ci/Release.
    [Parameter(Mandatory = $true)][string]$ProgramDirectory,
    # The version the programs report, such as 0.4.1.
    [Parameter(Mandatory = $true)][string]$Version,
    # CI also smoke-tests builds made before the release tag exists.
    [string]$ExpectedVersion = $Version,
    # A new folder for the zip, SHA256SUMS.txt and the smoke-test copy.
    [Parameter(Mandatory = $true)][string]$OutputDirectory,
    [string]$QtRoot = "",
    # Leave out diffzilla-service.exe, for a local check of a tree built without the service.
    [switch]$NoService
)

$ErrorActionPreference = "Stop"
if ($Version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+$') { throw "-Version must look like 1.2.3." }
$ProgramDirectory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ProgramDirectory)
$OutputDirectory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
if (Get-Item -LiteralPath $OutputDirectory -Force -ErrorAction SilentlyContinue) { throw "-OutputDirectory must be a new folder." }

$extraNames = @("diffzilla.exe", "diffzilla-record.exe")
if (-not $NoService) { $extraNames += "diffzilla-service.exe" }
$gui = Join-Path $ProgramDirectory "diffzilla-gui.exe"
$extras = @($extraNames | ForEach-Object { Join-Path $ProgramDirectory $_ })
foreach ($program in @($gui) + $extras) {
    if (-not (Test-Path -LiteralPath $program -PathType Leaf)) { throw "Missing built program: $program" }
}

$name = "diffzilla-$Version-win64"
$stage = Join-Path $OutputDirectory $name
$zip = Join-Path $OutputDirectory "$name.zip"
$smoke = Join-Path $OutputDirectory "smoke"
New-Item -ItemType Directory -Path $OutputDirectory | Out-Null

$deployArguments = @{ Executable = $gui; Configuration = "Release"; Destination = $stage; ExtraExecutables = $extras }
if ($QtRoot) { $deployArguments.QtRoot = $QtRoot }
& (Join-Path $PSScriptRoot "deploy_gui.ps1") @deployArguments

# Entries use forward slashes under one top folder, which Windows PowerShell's Compress-Archive does not.
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
$prefix = $stage.TrimEnd("\") + "\"
$relativePaths = [string[]]@(Get-ChildItem -LiteralPath $stage -File -Recurse | ForEach-Object { $_.FullName.Substring($prefix.Length).Replace("\", "/") })
[Array]::Sort($relativePaths, [StringComparer]::Ordinal)
$stream = [IO.File]::Open($zip, [IO.FileMode]::CreateNew)
try {
    $archive = New-Object IO.Compression.ZipArchive($stream, [IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($relative in $relativePaths) {
            [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, (Join-Path $stage $relative), "$name/$relative", [IO.Compression.CompressionLevel]::Optimal)
        }
    } finally { $archive.Dispose() }
} finally { $stream.Dispose() }
$zipHash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
[IO.File]::WriteAllText((Join-Path $OutputDirectory "SHA256SUMS.txt"), "$zipHash  $name.zip`n", [Text.UTF8Encoding]::new($false))

# Smoke test the unpacked zip with no Qt SDK, build tree or compiler on PATH.
[IO.Compression.ZipFile]::ExtractToDirectory($zip, $smoke)
$unpacked = Join-Path $smoke $name
$saved = @{}
foreach ($variable in @("PATH", "QTDIR", "QT_PLUGIN_PATH", "QT_QPA_PLATFORM_PLUGIN_PATH", "QT_QPA_PLATFORM", "QT_QPA_FONTDIR", "QML_IMPORT_PATH", "QML2_IMPORT_PATH")) {
    $saved[$variable] = [Environment]::GetEnvironmentVariable($variable, "Process")
    [Environment]::SetEnvironmentVariable($variable, $null, "Process")
}
try {
    $env:PATH = "$env:WINDIR\System32;$env:WINDIR"
    $cliVersion = (& (Join-Path $unpacked "diffzilla.exe") --version | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $cliVersion -ne "diffzilla $ExpectedVersion") { throw "diffzilla --version printed '$cliVersion', expected 'diffzilla $ExpectedVersion'." }
    if (-not $NoService) {
        $serviceVersion = (& (Join-Path $unpacked "diffzilla-service.exe") --version | Out-String).Trim()
        if ($LASTEXITCODE -ne 0 -or $serviceVersion -ne "diffzilla-service $ExpectedVersion") { throw "diffzilla-service --version printed '$serviceVersion'." }
    }

    if (Test-Path -LiteralPath (Join-Path $unpacked "platforms/qoffscreen.dll") -PathType Leaf) {
        $env:QT_QPA_PLATFORM = "offscreen"
        $env:QT_QPA_FONTDIR = "$env:WINDIR\Fonts"
    }
    $process = Start-Process -FilePath (Join-Path $unpacked "diffzilla-gui.exe") -ArgumentList "--smoke-test" -PassThru -WindowStyle Hidden
    if (-not $process.WaitForExit(60000)) { $process.Kill(); throw "diffzilla-gui --smoke-test did not finish within 60 seconds." }
    if ($process.ExitCode -ne 0) { throw "diffzilla-gui --smoke-test exited with $($process.ExitCode)." }
    $env:QT_QPA_PLATFORM = $null
    $env:QT_QPA_FONTDIR = $null

    # One recorded compiler call: a copy of cmd.exe stands in for cl.exe.
    $record = Join-Path $smoke "record"
    New-Item -ItemType Directory -Path (Join-Path $record "tools") | Out-Null
    Copy-Item -LiteralPath "$env:WINDIR\System32\cmd.exe" -Destination (Join-Path $record "tools/cl.exe")
    [IO.File]::WriteAllText((Join-Path $record "build.cmd"), "@cl.exe /c exit 0`r`n@exit /b %errorlevel%`r`n", [Text.Encoding]::ASCII)
    & (Join-Path $unpacked "diffzilla.exe") record-build (Join-Path $record "build.cmd") --real-tools (Join-Path $record "tools") --log (Join-Path $record "build.log") --directory $record | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "diffzilla record-build exited with $LASTEXITCODE." }
    $log = (& (Join-Path $unpacked "diffzilla.exe") record-log (Join-Path $record "build.log") --format json | Out-String) | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or $log.invocations -ne 1) { throw "record-log did not find the one recorded compiler call." }
} finally {
    foreach ($variable in $saved.Keys) { [Environment]::SetEnvironmentVariable($variable, $saved[$variable], "Process") }
}
Write-Host "Packaged and smoke-tested: $zip ($zipHash)"
