# Building

The primary development target is Windows x64 with the Visual Studio 2022 C++ tools, CMake 3.25 or newer, and C++20. The vendored Zydis and Zycore also need a C compiler. The host architecture does not change the output: the writer emits i386 COFF.

Each section below configures its own build directory. [CMake options](#cmake-options) lists every option with its default.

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

CTest registers `gui_diff` and the tests labelled `allocation-fault` only for Release. Run both configurations to cover Debug and Release behaviour.

The native suite requires Python 3.11 or newer and uses source-generated fixtures. The tests read generated images and objects as data. [Testing](testing.md) describes the coverage and the separate verifiers.

The core model and writer use only the C++ standard library. Image hashing uses the vendored PicoSHA2, TOML parsing uses toml++, and JSON parsing uses nlohmann JSON. Code analysis and the listing use Zydis and Zycore. Native configuration and compilation use these vendored copies; their pins and notices are in [`third_party/`](../../third_party).

For MSVC test builds, CMake looks beside the selected compiler for `dumpbin.exe`, `link.exe` and `lib.exe`. All three are required. It looks for the i386 `cl.exe` in the same toolset's x86 directory. To override a lookup, set `DIFFZILLA_DUMPBIN`, `DIFFZILLA_MSVC_LINK`, `DIFFZILLA_MSVC_LIB` or `DIFFZILLA_MSVC_CL_X86` to the path you want. CMake registers the ground-truth and `/bigobj` compiler workflows only when it finds the i386 `cl.exe`.

With MSVC, targets share two precompiled headers, built once by `diffzilla_pch_core` and `diffzilla_pch_qt`: one for the standard library and JSON, and one that adds the common Qt Widgets headers for GUI targets. This removes most of the parsing time per file. A target set up through `diffzilla_warnings()` uses them unless it has its own `/bigobj` or `/Zi` option or links only Qt Core. Configure with `-DDIFFZILLA_PCH=OFF` to compile every file on its own, for example to check that a file includes what it uses. The build also defines `WIN32_LEAN_AND_MEAN`, so a file that needs OLE, shell or socket declarations includes their headers itself.

Use `-DBUILD_TESTING=OFF` to skip the configured suites and their Python and test-tool lookup. The build still compiles `diffzilla_type_build_cli_tests` with `BUILD_TESTING=OFF`. Run `diffzilla --help` for the command list, and see the [CLI reference](../reference/cli.md) for details.

## Optional service and MCP adapter

The service is a backend without Qt. Turn it on with `DIFFZILLA_BUILD_SERVICE`, separately from the GUI:

```powershell
cmake -S . -B build/service -G "Visual Studio 17 2022" -A x64 `
  -DBUILD_TESTING=ON -DDIFFZILLA_BUILD_GUI=OFF -DDIFFZILLA_BUILD_SERVICE=ON
cmake --build build/service --config Release --parallel 4
ctest --test-dir build/service -C Release --output-on-failure
```

`diffzilla-service` needs no Python SDK to build or to run its native subprocess protocol. The optional MCP adapter uses Python 3.11 or newer and the pinned official `mcp==2.2.0` SDK. Installing that SDK needs network access and is a step you take yourself: the native CMake build never installs it. Follow [SDK setup and connection](../reference/mcp.md#sdk-setup-and-connection).

To add the SDK protocol tests to a service build with testing, set `-DDIFFZILLA_TEST_MCP=ON` and set `-DDIFFZILLA_MCP_PYTHON=<absolute-interpreter-path>` to an interpreter that already has the pinned SDK. Configuration checks the Python and SDK versions and fails if they are not available. It registers no global or per-user MCP configuration. You can turn on the GUI and the service in one build if you supply the prerequisites of both.

## Optional Qt editor

The editor requires shared Qt **6.11.2** for the `msvc2022_64` toolchain. Set `$qtSdk` to the absolute path of your matching SDK. To download the pinned SDK into the checkout, run [`tools/bootstrap_qt.ps1`](../../tools/bootstrap_qt.ps1) first.

```powershell
./tools/bootstrap_qt.ps1 -Python python
$qtSdk = (Resolve-Path .local/qt/6.11.2/msvc2022_64).Path
```

The bootstrap puts the SDK under `.local/qt`, and its Python environment and logs under `.local/qt-bootstrap`. The [Qt provenance notes](../../third_party/qt/README.md) record the SDK and installer pins.

Configure, build and launch from the checkout root. The last two commands put the Qt DLLs on `PATH` and start the editor.

```powershell
cmake -S . -B build/gui -G "Visual Studio 17 2022" -A x64 `
  -DBUILD_TESTING=OFF -DDIFFZILLA_BUILD_GUI=ON `
  "-DCMAKE_PREFIX_PATH=$qtSdk"
cmake --build build/gui --config Release --parallel 4
$env:PATH = (Join-Path $qtSdk "bin") + ";" + $env:PATH
./build/gui/Release/diffzilla-gui.exe
```

You can pass a project directory and `--image EXE` on launch. See the [editor manual](../manual/map-editor.md) for project and image selection.

For a contributor build, configure with `-DBUILD_TESTING=ON` instead. The editor uses Qt Core, Gui and Widgets, and the Windows SDK's DbgHelp for display names. The tests also require Qt Test. Build and test both configurations with the same Qt SDK on `PATH`:

```powershell
cmake --build build/gui --config Debug --parallel 4
ctest --test-dir build/gui -C Debug --output-on-failure
cmake --build build/gui --config Release --parallel 4
ctest --test-dir build/gui -C Release --output-on-failure
```

## Local GUI staging

To put the editor and the Qt files it needs into one folder:

```powershell
./tools/deploy_gui.ps1 -Executable build/gui/Release/diffzilla-gui.exe `
  -Configuration Release -Destination out/gui-release -QtRoot $qtSdk
./out/gui-release/diffzilla-gui.exe
```

[`deploy_gui.ps1`](../../tools/deploy_gui.ps1) requires a new destination. It stages the application, the required Qt libraries and plugins, the dependency licences and source references, and a hashed file manifest. It leaves out the Qt SDK and the compiler runtime. Release users need the official Microsoft Visual C++ 2015–2022 **x64** Redistributable. Debug staging is a developer check. Staging does not publish a release.

CI sets `-DDIFFZILLA_RELEASE_BUILD=ON` when the first version heading in the changelog matches the project version. A clean build then reports the plain version before the tag exists. **Help > About diffzilla** still shows the commit. The option defaults to `OFF`.

Pass `-ExtraExecutables` with `diffzilla.exe`, `diffzilla-record.exe` and `diffzilla-service.exe` to stage them beside the editor. [`package_release.ps1`](../../tools/package_release.ps1) does this for a release. It stages a Release build folder, zips it as `diffzilla-VERSION-win64.zip` and writes `SHA256SUMS.txt`. Then it unpacks the zip into a new folder and checks the programs there without Qt on `PATH`.

```powershell
./tools/package_release.ps1 -ProgramDirectory build/gui/Release -Version 0.4.1 `
  -OutputDirectory out/release -QtRoot $qtSdk
```

The project's [MIT license](../../LICENSE) does not replace dependency licences or Qt's licensing terms. Ship the dependency notices with every staged distribution, and comply with the licence that applies to your Qt SDK.

## Optional timing tools

Set `-DDIFFZILLA_BUILD_BENCHMARKS=ON` to build the developer benchmarks. Run them one at a time, so that other probes do not compete for wall time.

`diffzilla_scaling_benchmark` generates its own image and mapping. It writes JSON lines for indexing, queries, analysis, edits, history, saves and exports. Run the sequential suite from the checkout root, with a new output directory whose parent exists:

```powershell
cmake -S . -B build/performance -G "Visual Studio 17 2022" -A x64 `
  -DBUILD_TESTING=OFF -DDIFFZILLA_BUILD_BENCHMARKS=ON
cmake --build build/performance --config Release --target diffzilla_scaling_benchmark
python -B tools/run_performance_suite.py `
  --executable build/performance/Release/diffzilla_scaling_benchmark.exe `
  --output build/scaling-results `
  --counts 10000 100000 1000000 --iterations 9 --timeout 600
```

Use `--suite axes` to vary references, symbols, contributions and modules one at a time. To set dimensions directly, pass `--references`, `--symbols`, `--contributions`, `--modules`, `--bulk` and `--iterations` to the benchmark. Add a new `--work-dir` for persistence and export measurements. The scale suite also accepts `--history-steps N` for an undo/redo and memory workload. The runner records raw samples and exits nonzero for incomplete cases.

Run `diffzilla_allocation_benchmark` separately with the same workload options. It counts C++ allocation calls and requested bytes on the measured thread. Those bytes measure allocation traffic. Use the scaling target for wall time.

With the GUI enabled, run the suite with `--suite gui --project GENERATED_PROJECT --image INERT_IMAGE --executable GUI_BENCHMARK --output NEW_DIRECTORY`. Use `diffzilla_gui_latency_benchmark` as the executable and put the matching Qt runtime on `PATH`. It measures from a search edit made by the program, through the model update, to the Qt paint.

Turn on both `DIFFZILLA_BUILD_SERVICE` and `DIFFZILLA_BUILD_BENCHMARKS` to build `diffzilla_proof_benchmark`, which measures native proof calls. Run `python -B tools/run_proof_benchmark.py` with `--benchmark`, `--benchmark-sha256`, `--project`, `--digest`, `--image`, `--image-sha256`, `--request` and `--output` to measure on a new copy.

## Host scope

Test configurations without MSVC use a COFF parser and evaluator that need no Microsoft tools. That reduced check does not prove compatibility with the Microsoft linker, or full support for another host platform. Windows x64 is the primary target. See [supported formats](../reference/supported-formats.md) for the input and output limits.

Which tests are registered depends on the configuration and the toolchains found. Run `ctest --test-dir BUILD -C CONFIG -N` to list them instead of relying on a fixed test count.

## CMake options

| Option | Default | Effect |
|---|---|---|
| `BUILD_TESTING` | `ON` (CTest's default) | Configures the test suites and looks up Python and the test tools. With `OFF`, the build still compiles `diffzilla_type_build_cli_tests`. |
| `DIFFZILLA_BUILD_GUI` | `OFF` | Builds the Qt editor `diffzilla-gui`. Needs `CMAKE_PREFIX_PATH` set to the Qt SDK. |
| `DIFFZILLA_BUILD_SERVICE` | `OFF` | Builds the shared native mapping service `diffzilla-service`. |
| `DIFFZILLA_TEST_MCP` | `OFF` | Adds the official SDK protocol tests. Configuration fails unless `DIFFZILLA_BUILD_SERVICE` and `BUILD_TESTING` are on. |
| `DIFFZILLA_MCP_PYTHON` | empty | Absolute path of a Python interpreter that has the pinned MCP SDK. Used by `DIFFZILLA_TEST_MCP`. |
| `DIFFZILLA_BUILD_BENCHMARKS` | `OFF` | Builds the developer timing tools. With `DIFFZILLA_BUILD_SERVICE`, also `diffzilla_proof_benchmark`. |
| `DIFFZILLA_PCH` | `ON` | Shares precompiled headers between targets (MSVC). `OFF` compiles every file on its own. |
| `DIFFZILLA_FAULT_TESTS` | `ON` | Builds and registers the allocation-fault sweeps, in Release only. See [Testing](testing.md#fault-timing-and-path-gates). |
| `DIFFZILLA_DUMPBIN`, `DIFFZILLA_MSVC_LINK`, `DIFFZILLA_MSVC_LIB` | found beside the compiler | Paths of `dumpbin.exe`, `link.exe` and `lib.exe` for MSVC test builds. |
| `DIFFZILLA_MSVC_CL_X86` | found in the toolset's x86 directory | Path of the i386 `cl.exe`. Without it, the ground-truth and `/bigobj` workflows are not registered. |
| `CMAKE_PREFIX_PATH` | none | The Qt SDK directory for a GUI build. |

[Documentation index](../index.md) · [README](../../README.md)
