[CmdletBinding()]
param(
    [string]$Python = "python",
    [string]$SdkRoot = ""
)

$ErrorActionPreference = "Stop"
$qtVersion = "6.11.2"
$qtArchitecture = "win64_msvc2022_64"
$qtbaseCommit = "ef55f427f2c8b410d34f8a7681020a3000cf6866"
$aqtCommit = "8c3695d4a4e1ceabf6a74dc6c79681656dc6b74b"
$repositoryRoot = Split-Path -Parent $PSScriptRoot
if (-not $SdkRoot) { $SdkRoot = Join-Path $repositoryRoot ".local/qt" }
$SdkRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($SdkRoot)
$sdkDirectory = Join-Path $SdkRoot "$qtVersion/msvc2022_64"
$markerPath = Join-Path $sdkDirectory ".diffzilla-sdk.json"

function Invoke-Checked {
    param([string]$Executable, [string[]]$Arguments)
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Executable failed with exit code $LASTEXITCODE." }
}

function Test-Sdk {
    foreach ($relative in @(
        "bin/qmake.exe", "bin/qtpaths.exe", "bin/windeployqt.exe",
        "bin/Qt6Core.dll", "bin/Qt6Cored.dll", "bin/Qt6Widgets.dll", "bin/Qt6Widgetsd.dll",
        "lib/Qt6Core.lib", "lib/Qt6Cored.lib", "lib/Qt6Test.lib", "lib/Qt6Testd.lib",
        "include/QtWidgets/QWidget", "lib/cmake/Qt6/Qt6Config.cmake"
    )) {
        if (-not (Test-Path -LiteralPath (Join-Path $sdkDirectory $relative) -PathType Leaf)) {
            throw "Qt SDK is incomplete: missing $relative."
        }
    }
    $reported = & (Join-Path $sdkDirectory "bin/qmake.exe") -query QT_VERSION
    if ($LASTEXITCODE -ne 0 -or $reported.Trim() -ne $qtVersion) { throw "Unexpected Qt SDK version." }
    $sbom = Get-Content -LiteralPath (Join-Path $sdkDirectory "sbom/qtbase-6.11.2.spdx.json") -Raw -Encoding utf8 | ConvertFrom-Json
    $source = @($sbom.packages | Where-Object { $_.name -eq "qtbase" })
    if ($source.Count -ne 1 -or -not $source[0].downloadLocation.EndsWith("@$qtbaseCommit", [StringComparison]::Ordinal)) {
        throw "Qt SDK source revision does not match the pinned QtBase build."
    }
}

if (Test-Path -LiteralPath $markerPath -PathType Leaf) {
    $marker = Get-Content -LiteralPath $markerPath -Raw -Encoding utf8 | ConvertFrom-Json
    if ($marker.qt_version -ne $qtVersion -or $marker.architecture -ne $qtArchitecture -or $marker.aqt_commit -ne $aqtCommit) {
        throw "Existing SDK marker does not match the pinned bootstrap."
    }
    Test-Sdk
    Write-Host "Qt SDK ready: $sdkDirectory"
    return
}
if (Test-Path -LiteralPath $sdkDirectory) {
    throw "Unmanaged or incomplete SDK already exists at $sdkDirectory. Use a fresh -SdkRoot, or pass an existing SDK directly through CMAKE_PREFIX_PATH."
}

$toolRoot = Join-Path $repositoryRoot ".local/qt-bootstrap"
$venv = Join-Path $toolRoot "venv"
$venvPython = Join-Path $venv "Scripts/python.exe"
New-Item -ItemType Directory -Path $toolRoot -Force | Out-Null
if (-not (Test-Path -LiteralPath $venvPython -PathType Leaf)) {
    Invoke-Checked $Python @("-m", "venv", $venv)
}
Invoke-Checked $venvPython @("-m", "pip", "install", "--disable-pip-version-check",
    "git+https://github.com/miurahr/aqtinstall.git@$aqtCommit")
Push-Location -LiteralPath $toolRoot
try {
    Invoke-Checked $venvPython @("-m", "aqt", "install-qt", "windows", "desktop", $qtVersion, $qtArchitecture,
        "--archives", "qtbase", "--outputdir", $SdkRoot)
} finally {
    Pop-Location
}
Test-Sdk
$packages = & $venvPython -m pip freeze
if ($LASTEXITCODE -ne 0) { throw "Cannot record bootstrap package versions." }
[IO.File]::WriteAllText((Join-Path $toolRoot "installed-packages.txt"), (($packages -join "`n") + "`n"), [Text.UTF8Encoding]::new($false))
$marker = [ordered]@{
    schema_version = 1
    qt_version = $qtVersion
    architecture = $qtArchitecture
    qtbase_commit = $qtbaseCommit
    archives = @("qtbase")
    aqt_commit = $aqtCommit
    sdk_source = "https://download.qt.io/online/qtsdkrepository/windows_x86/desktop/qt6_6112/qt6_6112_msvc2022_64/Updates.xml"
}
[IO.File]::WriteAllText($markerPath, (($marker | ConvertTo-Json -Depth 4) -replace "`r`n", "`n") + "`n", [Text.UTF8Encoding]::new($false))
Write-Host "Qt SDK ready: $sdkDirectory"
