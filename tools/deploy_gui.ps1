[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Executable,
    [Parameter(Mandatory = $true)][ValidateSet("Debug", "Release")][string]$Configuration,
    [Parameter(Mandatory = $true)][string]$Destination,
    [string]$QtRoot = ""
)

$ErrorActionPreference = "Stop"
$repositoryRoot = Split-Path -Parent $PSScriptRoot
if (-not $QtRoot) { $QtRoot = Join-Path $repositoryRoot ".local/qt/6.11.2/msvc2022_64" }
$QtRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($QtRoot)
$Executable = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Executable)
$Destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Destination)
if (-not (Test-Path -LiteralPath $Executable -PathType Leaf) -or [IO.Path]::GetFileName($Executable) -ne "diffzilla-gui.exe") {
    throw "-Executable must name the built diffzilla-gui.exe."
}
if (Get-Item -LiteralPath $Destination -Force -ErrorAction SilentlyContinue) {
    throw "Deployment requires a new destination directory."
}
$destinationParent = [IO.Path]::GetDirectoryName($Destination)
if (-not $destinationParent -or -not [IO.Path]::GetFileName($Destination)) { throw "Invalid deployment destination." }

function Assert-NoLinks {
    param([string]$Path)
    $cursor = [IO.Path]::GetFullPath($Path)
    while ($cursor) {
        $entry = Get-Item -LiteralPath $cursor -Force -ErrorAction SilentlyContinue
        if ($entry -and ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Deployment paths must not contain links or junctions: $cursor"
        }
        $next = [IO.Path]::GetDirectoryName($cursor)
        if ($next -eq $cursor) { break }
        $cursor = $next
    }
}

function Write-Utf8Lf {
    param([string]$Path, [string]$Text)
    $normalized = $Text.Replace("`r`n", "`n")
    if (-not $normalized.EndsWith("`n")) { $normalized += "`n" }
    [IO.File]::WriteAllText($Path, $normalized, [Text.UTF8Encoding]::new($false))
}

$qtpaths = Join-Path $QtRoot "bin/qtpaths.exe"
$deployTool = Join-Path $QtRoot "bin/windeployqt.exe"
foreach ($inputFile in @($qtpaths, $deployTool, (Join-Path $QtRoot "sbom/qtbase-6.11.2.spdx.json"))) {
    if (-not (Test-Path -LiteralPath $inputFile -PathType Leaf)) { throw "Missing pinned Qt deployment input: $inputFile" }
}
$version = & $qtpaths --qt-version
if ($LASTEXITCODE -ne 0 -or $version.Trim() -ne "6.11.2") { throw "Deployment requires the pinned Qt 6.11.2 kit." }
$dependencyFiles = @(
    "picosha2/LICENSE", "picosha2/README.md",
    "tomlplusplus/LICENSE", "tomlplusplus/README.md",
    "nlohmann-json/LICENSE.MIT", "nlohmann-json/README.md",
    "zydis/LICENSE", "zydis/PROVENANCE.md",
    "zycore/LICENSE", "zycore/PROVENANCE.md",
    "qt/README.md", "qt/SOURCES.json"
)
foreach ($relative in $dependencyFiles) {
    if (-not (Test-Path -LiteralPath (Join-Path $repositoryRoot "third_party/$relative") -PathType Leaf)) {
        throw "Missing dependency notice: $relative"
    }
}
$qtSource = Get-Content -LiteralPath (Join-Path $repositoryRoot "third_party/qt/SOURCES.json") -Raw -Encoding utf8 | ConvertFrom-Json
$sdkSbom = Get-Content -LiteralPath (Join-Path $QtRoot "sbom/qtbase-6.11.2.spdx.json") -Raw -Encoding utf8 | ConvertFrom-Json
$qtPackage = @($sdkSbom.packages | Where-Object { $_.name -eq "qtbase" })
if ($qtPackage.Count -ne 1 -or -not $qtPackage[0].downloadLocation.EndsWith("@" + $qtSource.qtbase_commit, [StringComparison]::Ordinal)) {
    throw "Qt SDK source revision differs from the recorded deployment provenance."
}
foreach ($license in $qtSource.license_files) {
    $sourceFile = Join-Path $repositoryRoot ("third_party/qt/" + $license.path)
    if ((Get-FileHash -LiteralPath $sourceFile -Algorithm SHA256).Hash.ToLowerInvariant() -ne $license.sha256) {
        throw "Qt license text differs from its recorded upstream digest: $($license.path)"
    }
}
Assert-NoLinks $destinationParent
New-Item -ItemType Directory -Path $destinationParent -Force | Out-Null
$staging = Join-Path $destinationParent ("." + [IO.Path]::GetFileName($Destination) + ".stage-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $staging | Out-Null
$originalPath = $env:PATH
try {
    Copy-Item -LiteralPath $Executable -Destination (Join-Path $staging "diffzilla-gui.exe")
    $env:PATH = (Join-Path $QtRoot "bin") + [IO.Path]::PathSeparator + $originalPath
    & $deployTool ("--" + $Configuration.ToLowerInvariant()) --no-compiler-runtime --no-translations --no-opengl-sw --skip-plugin-types generic --qtpaths $qtpaths --dir $staging (Join-Path $staging "diffzilla-gui.exe")
    if ($LASTEXITCODE -ne 0) { throw "windeployqt failed with exit code $LASTEXITCODE." }
    $suffix = if ($Configuration -eq "Debug") { "d" } else { "" }
    foreach ($relative in @("Qt6Core$suffix.dll", "Qt6Gui$suffix.dll", "Qt6Widgets$suffix.dll", "platforms/qwindows$suffix.dll")) {
        if (-not (Test-Path -LiteralPath (Join-Path $staging $relative) -PathType Leaf)) {
            throw "Deployment omitted required Qt runtime file: $relative"
        }
    }
    Write-Utf8Lf (Join-Path $staging "qt.conf") "[Paths]`nPrefix=.`nPlugins=.`n"
    $notices = Join-Path $staging "notices"
    New-Item -ItemType Directory -Path $notices | Out-Null
    foreach ($relative in $dependencyFiles) {
        $target = Join-Path $notices $relative
        New-Item -ItemType Directory -Path ([IO.Path]::GetDirectoryName($target)) -Force | Out-Null
        Copy-Item -LiteralPath (Join-Path $repositoryRoot "third_party/$relative") -Destination $target
    }
    Copy-Item -LiteralPath (Join-Path $repositoryRoot "third_party/qt/LICENSES") -Destination (Join-Path $notices "qt/LICENSES") -Recurse
    Copy-Item -LiteralPath (Join-Path $QtRoot "sbom/qtbase-6.11.2.spdx.json") -Destination (Join-Path $notices "qt/qtbase-6.11.2.spdx.json")
    $applicationLicense = "not-declared-in-repository"
    foreach ($name in @("LICENSE", "LICENSE.md", "COPYING")) {
        $candidate = Join-Path $repositoryRoot $name
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            Copy-Item -LiteralPath $candidate -Destination (Join-Path $notices "diffzilla-$name")
            $applicationLicense = "notices/diffzilla-$name"
            break
        }
    }
    $dependencies = @(
        [ordered]@{ name="QtBase"; version="6.11.2"; commit=$qtSource.qtbase_commit; linkage="shared"; source=$qtSource.corresponding_source; notices="notices/qt" },
        [ordered]@{ name="PicoSHA2"; version="1.0.1"; commit="161cb3fc4170fa7a3eca9e582cebd27cc4d1fe29"; license="MIT"; linkage="compiled"; source="https://github.com/okdshin/PicoSHA2/tree/161cb3fc4170fa7a3eca9e582cebd27cc4d1fe29"; notices="notices/picosha2" },
        [ordered]@{ name="toml++"; version="3.4.0"; commit="30172438cee64926dc41fdd9c11fb3ba5b2ba9de"; license="MIT"; linkage="compiled"; source="https://github.com/marzer/tomlplusplus/tree/30172438cee64926dc41fdd9c11fb3ba5b2ba9de"; notices="notices/tomlplusplus" },
        [ordered]@{ name="nlohmann JSON"; version="3.12.0"; tag="v3.12.0"; license="MIT"; linkage="compiled"; source="https://github.com/nlohmann/json/tree/v3.12.0"; notices="notices/nlohmann-json" }
    )
    foreach ($component in @("zydis", "zycore")) {
        $provenance = Get-Content -LiteralPath (Join-Path $repositoryRoot "third_party/$component/PROVENANCE.md") -Raw -Encoding utf8
        $commit = [regex]::Match($provenance, "Pinned commit:\s*[^a-f0-9]*([a-f0-9]{40})").Groups[1].Value
        $upstream = [regex]::Match($provenance, "Upstream:\s*(https://[^\s]+)").Groups[1].Value
        if (-not $commit -or -not $upstream) { throw "Cannot read $component source provenance." }
        $dependencies += [ordered]@{ name=$component; commit=$commit; license="MIT"; linkage="static"; source="$upstream/tree/$commit"; notices="notices/$component" }
    }
    $revision = $null
    $dirty = $null
    if (Get-Command git -ErrorAction SilentlyContinue) {
        $revision = & git -C $repositoryRoot rev-parse HEAD 2>$null
        if ($LASTEXITCODE -eq 0) {
            $status = & git -C $repositoryRoot status --porcelain --untracked-files=normal
            if ($LASTEXITCODE -ne 0) { throw "Cannot record source worktree state." }
            $dirty = [bool]$status
        } else { $revision = $null }
    }
    $manifest = [ordered]@{
        schema_version = 1
        configuration = $Configuration
        application = "diffzilla-gui.exe"
        application_sha256 = (Get-FileHash -LiteralPath (Join-Path $staging "diffzilla-gui.exe") -Algorithm SHA256).Hash.ToLowerInvariant()
        application_license = $applicationLicense
        repository_revision_at_deployment = $revision
        worktree_dirty_at_deployment = $dirty
        compiler_runtime = "excluded; requires official Microsoft Visual C++ 2015-2022 x64 Redistributable for Release"
        debug_distribution = "Debug staging is for developer and CI verification"
        qt_bootstrap_commit = $qtSource.aqt_commit
        dependencies = $dependencies
    }
    Write-Utf8Lf (Join-Path $staging "source-manifest.json") ($manifest | ConvertTo-Json -Depth 8)
    Write-Utf8Lf (Join-Path $staging "THIRD_PARTY_NOTICES.md") @"
# diffzilla GUI local deployment

Dependency license texts, source provenance, and Qt's SDK-level SPDX inventory are under notices. The Qt inventory includes SDK components that this application does not use. source-manifest.json records the executable hash, dependencies, and repository state observed during deployment.

The compiler runtime is not included. Release builds require the official Microsoft Visual C++ 2015-2022 x64 Redistributable. Debug staging is for developer and CI verification.

The application license is recorded in source-manifest.json. If no application license is declared, this local staging output does not establish permission to redistribute the application's source or executable.
"@
    $prefix = $staging.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    $paths = [string[]]@(Get-ChildItem -LiteralPath $staging -File -Recurse | ForEach-Object { $_.FullName.Substring($prefix.Length).Replace("\", "/") })
    [Array]::Sort($paths, [StringComparer]::Ordinal)
    $files = @()
    foreach ($relative in $paths) {
        $file = Get-Item -LiteralPath (Join-Path $staging $relative)
        $files += [ordered]@{ path=$relative; bytes=$file.Length; sha256=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant() }
    }
    Write-Utf8Lf (Join-Path $staging "files.json") ([ordered]@{ schema_version=1; files=$files } | ConvertTo-Json -Depth 5)
    if (Get-Item -LiteralPath $Destination -Force -ErrorAction SilentlyContinue) { throw "Deployment destination appeared during staging." }
    Assert-NoLinks $destinationParent
    [IO.Directory]::Move($staging, $Destination)
    Write-Host "GUI staged: $Destination"
} finally {
    $env:PATH = $originalPath
    if (Test-Path -LiteralPath $staging) {
        $checked = [IO.Path]::GetFullPath($staging)
        $parentPrefix = $destinationParent.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
        if (-not $checked.StartsWith($parentPrefix, [StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetDirectoryName($checked) -ne $destinationParent) {
            throw "Refusing cleanup outside the deployment parent."
        }
        Assert-NoLinks $checked
        Remove-Item -LiteralPath $checked -Recurse -Force
    }
}
