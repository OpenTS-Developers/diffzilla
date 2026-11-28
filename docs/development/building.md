# Building

The primary development target is Windows x64 with Visual Studio 2022 C++ tools, CMake 3.25 or newer, and C++20. A C compiler is also required for vendored Zydis/Zycore. Host architecture does not change output architecture: the writer emits i386 COFF.

## Native CLI and libraries

Run from the checkout root:

```powershell
cmake -S . -B build/native -G "Visual Studio 17 2022" -A x64 `
  -DBUILD_TESTING=ON -DDIFFZILLA_BUILD_GUI=OFF -DDIFFZILLA_BUILD_SERVICE=OFF
cmake --build build/native --config Debug --parallel 4
ctest --test-dir build/native -C Debug --output-on-failure
cmake --build build/native --config Release --parallel 4
ctest --test-dir build/native -C Release --output-on-failure
```

CTest registers `gui_diff` and the tests labeled `allocation-fault` only for Release. Run both configurations to cover Debug and Release behavior.

The native suite requires Python 3.11 or newer. It uses source-generated fixtures. The tests read generated images and objects as data. [Testing](testing.md) describes the coverage and independent checks.

The core model and writer use the C++ standard library. Image hashing uses vendored PicoSHA2, TOML parsing uses toml++, and JSON parsing uses nlohmann JSON. Code analysis and listing use Zydis and Zycore. Native configuration and compilation use these local dependencies. See the pins and notices in [`third_party/`](../../third_party).

For MSVC test builds, CMake looks beside the selected compiler for `dumpbin.exe`, `link.exe` and `lib.exe`. All three are required. It looks for i386 `cl.exe` in the same toolset's x86 directory. Set `DIFFZILLA_DUMPBIN`, `DIFFZILLA_MSVC_LINK`, `DIFFZILLA_MSVC_LIB` or `DIFFZILLA_MSVC_CL_X86` to explicit paths to override the lookup. CMake registers the ground-truth and `/bigobj` compiler workflows only when it finds i386 `cl.exe`.

With MSVC, targets share two precompiled headers (standard library and JSON, plus common Qt Widgets headers for GUI targets), built once by `diffzilla_pch_core` and `diffzilla_pch_qt`. This removes most per-file parsing time. A target set up through `diffzilla_warnings()` takes part unless it has its own `/bigobj` or `/Zi` option or links only Qt Core. Configure with `-DDIFFZILLA_PCH=OFF` to compile every file on its own, for example to check that a file includes what it uses. The build also defines `WIN32_LEAN_AND_MEAN`, so a file that needs OLE, shell or socket declarations includes their headers itself.

Use `-DBUILD_TESTING=OFF` to skip the configured suites and their Python and test-tool lookup. The build still compiles `diffzilla_type_build_cli_tests` with `BUILD_TESTING=OFF`. Use `diffzilla --help` for the command list. See the [CLI reference](../reference/cli.md) for details.

## Optional service and MCP adapter

The Qt-free backend is independently enabled:

```powershell
cmake -S . -B build/service -G "Visual Studio 17 2022" -A x64 `
  -DBUILD_TESTING=ON -DDIFFZILLA_BUILD_GUI=OFF -DDIFFZILLA_BUILD_SERVICE=ON
cmake --build build/service --config Release --parallel 4
ctest --test-dir build/service -C Release --output-on-failure
```

`diffzilla-service` needs no Python SDK to build or run its native subprocess protocol. The optional MCP adapter uses Python 3.11+ and the pinned official `mcp==2.2.0` SDK. Installing that SDK is a separate, explicit network action; native CMake never installs it. Follow [SDK setup and connection](../reference/mcp.md#sdk-setup-and-connection).

To add SDK protocol tests to a service/testing build, set `-DDIFFZILLA_TEST_MCP=ON` and `-DDIFFZILLA_MCP_PYTHON=<absolute-interpreter-path>` to an interpreter where the pinned SDK is already installed. Configuration checks its Python and SDK versions and fails if unavailable. It does not register global/user MCP configuration. GUI and service options can be enabled together with both sets of prerequisites supplied explicitly.

## Optional Qt editor

The editor requires shared Qt **6.11.2** for the `msvc2022_64` toolchain. Set `$qtSdk` to the absolute path of your matching SDK. To download the pinned SDK into the checkout, run [`tools/bootstrap_qt.ps1`](../../tools/bootstrap_qt.ps1) first.

```powershell
./tools/bootstrap_qt.ps1 -Python python
$qtSdk = (Resolve-Path .local/qt/6.11.2/msvc2022_64).Path
```

The bootstrap puts the SDK under `.local/qt` and its Python environment and logs under `.local/qt-bootstrap`. The [Qt provenance notes](../../third_party/qt/README.md) record the SDK and installer pins.

Configure, build and launch from the checkout root. The last two commands put the Qt DLLs on `PATH` and start the editor.

```powershell
cmake -S . -B build/gui -G "Visual Studio 17 2022" -A x64 `
  -DBUILD_TESTING=OFF -DDIFFZILLA_BUILD_GUI=ON `
  "-DCMAKE_PREFIX_PATH=$qtSdk"
cmake --build build/gui --config Release --parallel 4
$env:PATH = (Join-Path $qtSdk "bin") + ";" + $env:PATH
./build/gui/Release/diffzilla-gui.exe
```

You can pass a project directory and `--image EXE` on launch. See the [editor manual](../manual/editor.md) for project and image selection.

For a contributor build, configure with `-DBUILD_TESTING=ON` instead. The editor uses Qt Core, Gui and Widgets and the Windows SDK's DbgHelp for display names. The tests also require Qt Test. Build and test both configurations with the same Qt SDK on `PATH`.

```powershell
cmake --build build/gui --config Debug --parallel 4
ctest --test-dir build/gui -C Debug --output-on-failure
cmake --build build/gui --config Release --parallel 4
ctest --test-dir build/gui -C Release --output-on-failure
```

## Local GUI staging

```powershell
./tools/deploy_gui.ps1 -Executable build/gui/Release/diffzilla-gui.exe `
  -Configuration Release -Destination out/gui-release -QtRoot $qtSdk
./out/gui-release/diffzilla-gui.exe
```

[`deploy_gui.ps1`](../../tools/deploy_gui.ps1) requires a new destination. It stages the application, required Qt libraries/plugins, dependency licenses/source references and a hashed file manifest. It excludes the Qt SDK and compiler runtime. Release users need the official Microsoft Visual C++ 2015–2022 **x64** Redistributable. Debug staging is a developer check. Staging does not publish a release.

Pass `-ExtraExecutables` with `diffzilla.exe`, `diffzilla-record.exe` and `diffzilla-service.exe` to stage them beside the editor. [`package_release.ps1`](../../tools/package_release.ps1) does this for a release: it stages a Release build folder, zips it as `diffzilla-VERSION-win64.zip`, writes `SHA256SUMS.txt`, and then unpacks the zip into a new folder and checks the programs there without Qt on `PATH`.

```powershell
./tools/package_release.ps1 -ProgramDirectory build/gui/Release -Version 0.4.1 `
  -OutputDirectory out/release -QtRoot $qtSdk
```

The project's [MIT license](../../LICENSE) does not replace dependency licenses or Qt's licensing terms. Keep dependency notices with staged distributions and comply with the license applicable to your Qt SDK.

## Optional timing tools

Set `-DDIFFZILLA_BUILD_BENCHMARKS=ON` to enable the developer benchmarks. Run them one at a time to measure wall time without competition from other probes.

`diffzilla_scaling_benchmark` generates its own image and mapping. It emits
JSON lines for indexing, queries, analysis, edits, history, saves and exports.
Run the sequential suite from the checkout root with a new output directory
whose parent exists:

```powershell
cmake -S . -B build/performance -G "Visual Studio 17 2022" -A x64 `
  -DBUILD_TESTING=OFF -DDIFFZILLA_BUILD_BENCHMARKS=ON
cmake --build build/performance --config Release --target diffzilla_scaling_benchmark
python -B tools/run_performance_suite.py `
  --executable build/performance/Release/diffzilla_scaling_benchmark.exe `
  --output build/scaling-results `
  --counts 10000 100000 1000000 --iterations 9 --timeout 600
```

Use `--suite axes` to vary references, symbols, contributions and modules one
at a time. To set dimensions directly, pass `--references`, `--symbols`,
`--contributions`, `--modules`, `--bulk` and `--iterations` to the benchmark.
Add a new `--work-dir` for persistence and export measurements. The scale
suite also accepts `--history-steps N` for an undo/redo and memory workload.
The runner records raw samples and exits nonzero for incomplete cases.

Run `diffzilla_allocation_benchmark` separately with the same workload options.
It counts C++ allocation calls and requested bytes on the measured thread.
Those bytes measure allocation traffic. Use the scaling target for wall time.

With the GUI enabled, run the suite with `--suite gui --project GENERATED_PROJECT
--image INERT_IMAGE --executable GUI_BENCHMARK --output NEW_DIRECTORY`. Use
`diffzilla_gui_latency_benchmark` and put the matching Qt runtime on `PATH`.
It measures from a programmatic search edit through model update and Qt paint.

Enable both `DIFFZILLA_BUILD_SERVICE=ON` and `DIFFZILLA_BUILD_BENCHMARKS=ON`
to build `diffzilla_proof_benchmark` and measure native proof calls.
Run `python -B tools/run_proof_benchmark.py` with
`--benchmark`, `--benchmark-sha256`, `--project`, `--digest`, `--image`,
`--image-sha256`, `--request` and `--output` to measure on a new copy.

## Host scope

Non-MSVC test configurations select independent COFF parsing/evaluation without Microsoft tools. That reduced check does not establish Microsoft linker compatibility or full support for another host platform. Windows x64 is the primary target; see [supported formats](../reference/supported-formats.md) for input/output limits. Test registration depends on configuration and available toolchains; use `ctest --test-dir BUILD -C CONFIG -N` to list it rather than relying on a fixed test count.

[Documentation index](../index.md) · [README](../../README.md)
