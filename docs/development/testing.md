# Testing and independent verification

The default suite uses source-generated PE bytes and native metadata. Microsoft-toolchain tests also compile and link freestanding i386 C fixtures from [`tests/fixtures/ground-truth/`](../../tests/fixtures/ground-truth). The tests read generated images and objects as data.

## Run the configured suite

Follow [building](building.md) to configure the desired native, GUI or service build, then run:

```powershell
cmake --build build/native --config Debug --parallel 4
ctest --test-dir build/native -C Debug --output-on-failure
cmake --build build/native --config Release --parallel 4
ctest --test-dir build/native -C Release --output-on-failure
ctest --test-dir build/native -C Release -N
```

Use your configured build directory in every command. The last command lists the tests for that build and configuration. GUI tests require Qt Test and include `gui_icon_resources`. Native RPC and job tests require the service. MCP tests require the pinned SDK and interpreter. The independent verifier tests require Capstone; install it with `python -m pip install -r tests/requirements.lock`. The `mcp_synthetic_workflow` script returns skip code 77 if its SDK prerequisite is unavailable at runtime.

## Fault, timing and path gates

- An allocation failure must leave files, history and drafts unchanged or produce the full intended result. If a saved commit needs recovery, it must recover to the complete state before or after the commit. With `DIFFZILLA_FAULT_TESTS` enabled, the Release `*_failure_tests` executables inject failure at each allocation in turn. CTest uses the `allocation-fault` label for these sweeps.
- The build checks the hashes of the pinned toml++ and nlohmann::json headers before applying overlays. The [toml++ overlay](../../cmake/TomlCompatibility.cmake) lets allocating operations throw. The [JSON overlay](../../cmake/JsonCompatibility.cmake) lets destruction finish if flattening nested values runs out of memory.
- In MSVC Release, use an init-capture such as `[root = root]` to copy a reference parameter on a path that must handle allocation failure. A plain by-copy capture can terminate if that copy fails. In MSVC Debug, use a sized constructor or another constructor that can throw when a container may fail to allocate its debug proxy inside a `noexcept` default constructor.
- `timing_gates` runs serially under the `timing` label. It checks that routine edits on a project with 100,000 references use native tables and reuse the Listing, and that Save writes only the affected files. `DIFFZILLA_TIMING_GATE_SCALE` scales the time limits. Debug runs the same checks with looser limits.
- A case of a split program gets extra labels from [`tests/test_labels.tsv`](../../tests/test_labels.tsv). Other entries set them where they are registered. `timing` marks a wall-clock or CPU-time budget. `scale` marks a case too slow for an unoptimized build on the CI runner, so the CI Debug jobs leave it out and Release runs it. `serial` marks a case whose fixture timing fails on a busy machine, so CI runs it one at a time after the rest. A row for a case the build doesn't list registers a failing `test_labels.STALE` entry.
- Use extended-length paths for physical I/O on Windows. `deep_path_workflow` runs the synthetic mapping workflow under a deep root so journal, history and repacked files can exceed `MAX_PATH`.

## Diff latency and asynchronous capture

`diff_latency` prints JSON timings from generated inputs. Four comparison cases cover identical code, an immediate edit, an insertion, and an insertion with 100 shifted branch destinations. Each case runs twelve comparisons on 2,000 target instructions and checks the verdict and rows. These Release cases require p95 below 30 ms at scale 1.

The larger case uses 20,001 symbols, 100,001 references and 10,001 contributions. It times capture and comparison after each of twelve symbol renames. At scale 1, Release p95 must stay below 100 ms without a full project materialization. Cold Listing construction and first capture have a separate 100 ms limit.

Run `ctest --test-dir BUILD -C Release -R '^diff_latency$' -V` to print the timing results. `DIFFZILLA_TIMING_GATE_SCALE` scales the Release limits and must be finite and at least one. Debug runs the functional assertions and records timings with `gate_active: false`. The measurement covers comparison work. File refresh, GUI repaint and fold or type validation are outside that interval.

`gui_diff_latency` uses the large fixture and shows a 2,000-instruction function. It measures twelve renames from the edit request through viewport paint. It checks the new generation, operand name and verdict. Release p95 must remain below 250 ms at scale 1. Debug checks the same results without a timing limit. The test undoes the edits and checks that saved inputs did not change. Run `ctest --test-dir GUI_BUILD -C Release -R '^gui_diff_latency$' -V` for the JSON timings.

`gui_diff` pauses a capture to check that edits still apply, stale results cannot repair the mapping and the latest queued selection takes priority. It also checks that closing a session discards queued results. A focus test changes the configured object while the window is inactive and checks that activation captures the new path.

## Render the GUI for review

`tools/make_gui_fixture.py --out DIRECTORY` builds a synthetic project with the x86 MSVC tools. The `diffzilla_gui_capture` target, which is not part of the default build, opens the real windows on it and writes one PNG and one JSON inventory of visible controls per screen:

```powershell
python tools/make_gui_fixture.py --out build/gui/fixture
cmake --build build/gui --config Release --target diffzilla_gui_capture
build/gui/Release/diffzilla_gui_capture build/gui/fixture build/gui/screens main,diff,image,linked
```

Before capturing the linked window, generate `inputs.json` in the fixture directory with [`diffzilla link-inputs`](../reference/cli.md). Add the Qt DLL directory to `PATH`. The capture tool moves each window to the primary screen. It uses the session's display scale, and `QWidget::grab` omits native title bars.

Desktop runs and runs with `QT_QPA_PLATFORM=offscreen` both apply the app's Fusion-based theme. The screenshots in `docs/images` are unannotated captures of the app on synthetic input. `--workspace-synthetic OUTPUT dark-grey` captures a Project summary with sample object scores. The `switch` phase of `diffzilla_gui_widget_tests` can capture the **Define function** dialog with `--screenshots`, using the switch fixture from `tests/gui_workflow.py`.

## Compare the native engine with objdiff

`diff_objdiff_controls` is a portable in-memory test of 14 generated code/relocation cases. It checks expected match verdicts and the comparison gates without requiring Rust, objdiff or a historical compiler. An explicit reference run starts objdiff through the shared process runner; it requires an absolute ordinary objdiff 3.8.3 executable and a new output directory whose parent exists:

```powershell
cmake --build build/native --config Release --target diffzilla_diff_objdiff_compare
ctest --test-dir build/native -C Release -R '^diff_objdiff_controls$' --output-on-failure
& ./build/native/Release/diffzilla_diff_objdiff_compare.exe `
  --objdiff '<absolute-objdiff-exe>' --work-dir build/objdiff-comparison
```

The reference run records executable/version/input hashes, effective native criteria, raw objdiff output, score deltas and row agreement in `report.json`, alongside the generated objects. It verifies that the executable and object bytes remain unchanged. It runs no project commands and executes no generated COFF input.

Comparable cases must agree on whether a difference exists, stay within five percentage points and reach a row Jaccard index of at least 0.8. Row identities use both instruction offsets and an equal/changed classification, including gaps; this does not compare presentation tokens or colors. A separately asserted policy control requires our default to flag different names at equal COFF offsets while stock objdiff accepts them. It is recorded outside the comparable-case gate. Missing/spurious verdicts, excess score drift, poor alignment and non-finite scores have negative controls. The report distinguishes a portable run from an executed reference comparison.

This initial matrix covers operands, opcodes, insertion/deletion, repetitive code, shifted branches, anonymous names and relocation addend/storage/extern behavior. It does not establish complete compiler-corpus, padding, data-statistics or GUI feature parity.

The same driver accepts supplied objects with an explicit expected verdict:

```powershell
& ./build/native/Release/diffzilla_diff_objdiff_compare.exe `
  --objdiff '<absolute-objdiff-exe>' --target '<absolute-target-object>' `
  --base '<absolute-base-object>' --symbol _scaled --expect equal `
  --work-dir build/objdiff-object-comparison
```

`--expect different` requires both engines to detect a difference. Native completeness and established extent are required in either mode. `comparable_passed` records the ordinary score/row gate. A separately recorded `policy_difference` can account for stock objdiff inferring a shorter trailing-filler extent only when the captured bytes are identical, independent COFF evidence covers the complete tail, all body rows agree and the reference penalty consists exactly of those deleted tail instructions. Raw percentages and rows remain in the report. Changed tails, missing evidence and body differences have refusal controls; this is not a blanket padding exception.

`verify_vc6_diff_loop.py --comparison-driver ABSOLUTE_DRIVER --objdiff ABSOLUTE_REFERENCE` adds this check to its guarded real-VC6 build/export workflow. Both options are required together. The fixture covers ten ordinary code functions, including a loop and conditional branches, under `/O2` and `/Od`. A negative expected-verdict control must fail; independent export checks and unchanged-artifact guards still run. BSS geometry and the two known incomplete capabilities remain separate from the code-row comparison.


## Coverage by contract

| Area | Test families and checks |
|---|---|
| Core and writer | `model`, `coff`, `coff_metadata`, `coff_independent`: IDs, relocation arithmetic, field boundaries, COMDAT, BSS and deterministic bytes |
| Image and project | `image`, `project`, `project_io`, `seed`: PE backing and imports, project format, partition checks, type bundles and IAT seeding |
| Atomic edits | `allocation`, `symbol`, `operations`, `edit`, `editor_save`, `changes`, `edit_request`, `changes_workflow`, `project_transaction`: edit groups, conflicts, stale writes, Save adoption, receipts and recovery |
| Analysis and queries | `listing`, `listing_query`, `scan`, `query`, `task`: bounded decoding, owned pages, reference proposals and cooperative cancellation |
| Export packages | `export`, `native_workflow`, `export_verifier`, `export_verifier_workflow`, `export_suite_workflow`: unit outcomes, exact joins and hashes, independent arithmetic and corrupt-package refusal |
| Compiled answer key | `ground_truth_workflow`: derive mapping facts from compiler objects and a linker map, then verify native export, seeding and scanning |
| Object comparison | `diff_coff`, `diff_coff_storage`, `bigobj_compiler`, `diff_compare`, `diff_policy`: COFF input bounds, COMDAT extents, pointer tables, `/bigobj`, and code and data comparison |
| Project comparison | `diff_project`, `diff_incremental`, `diff_cli_workflow`: reference routing, edited and fresh input parity, saved CLI thresholds and effective settings |
| Comparison reports | `diff_score_deltas`, `diff_report_workflow`, `diff_report_unit_scope_workflow`: score deltas, cache hits and invalidation, fresh-report parity and selective unit recomparison |
| Package inputs | `diff_package`, `diff_package_workflow`: immutable capture, COFF joins, owner and member layout queries, bounded refusals and rehashed corruption checks |
| Diff persistence | `diff_settings`, `diff_configuration_workflow`, `diff_configuration_provenance`: settings syntax, undo/redo, stale writes and mapping identity in revision 2 packages |
| Recorded builds | `record_standin`, `recorded_build`, `toolchain_capture`, `toolchain_capture_cli`: argument and environment capture, response files, replay, build-file output and refusal cases |
| Type builds | `type_build_cli`: review, approval, exclusion, publication and type hints |
| GUI build workflow | `gui_build`, `gui_build_integration`: command review, approval, output-read coordination, streaming, cancellation and post-build refresh |
| Child processes | `process_runner`, `process_build_runner`, `process_output`, `process_cleanup`: quoting, per-child state, streamed output, budgets and descendant cleanup |
| Historical diff probes | `diff_toolchain_probe`: generated VC5/VC6 objects and a corrupt weak-record control. See [the fixture corpus](../../tests/fixtures/diff-toolchain/README.md). |
| GUI | `symbol_names`, `listing_model`, `image_locations`, `gui_workspace`, `gui_image_diff`: presentation, scrolling, stale-result protection, comparison controls and scores after rebuilt files change |
| GUI theme and style | `gui_theme`, `gui_style_rules`: theme switching, readability and style rules in GUI source |
| Shared service | `service`, `service_jobs`, `rpc_codec`, `service_rpc_workflow`, `service_jobs_workflow`: draft conflicts, replay guards, saved-input jobs, publication and cancellation |
| MCP protocol | `mcp_workflow`: HTTP and stdio clients, all 61 closed tool schemas, resources, shared contexts, authorization, function promotion and jobs |
| Synthetic workflows | `synthetic_fixture`, `synthetic_mapping_workflow`, `gui_synthetic_workflow`, `mcp_synthetic_workflow`: generated inputs, mapping sessions, save guards and independent package checks |
| Fault, timing and paths | `allocation-fault` (CTest label), `timing_gates`, `deep_path_workflow`: allocation failure, edit and Save costs, and deep roots |
| Test registration | `test_inventory`, `test_registration`: configured CTest entries and registration rules |
| CLI surface | `cli_help`, `cli_version`, `cli_invalid`: help, version and unsupported arguments |

The `record_standin` and `toolchain_capture_cli` workflows require Windows. CTest registers `bigobj_compiler` only when the MSVC x86 compiler is available.

A focused run uses `ctest --test-dir BUILD -C CONFIG -R PATTERN --output-on-failure`. Use `-V` to inspect the independent verifier's commands and results. Tests asserting transport shutdown or cancellation do not treat a lost reply as write rollback.

## Independent COFF and linker checks

```powershell
ctest --test-dir build/native -C Release -R '^coff_independent$' -V
```

[`tests/verify_coff.py`](../../tests/verify_coff.py) owns expected names, sizes, fields and layouts separately from the writer. It checks DIR32/REL32 addends `0`, `6`, `-4`, section auxiliary slots, long/repeated names, BSS without payload and an external definition supplied by a second object. An unaligned REL32 field follows `E8`; a data field ends exactly at a section boundary and targets an interior BSS symbol. Core rebinding from `neighbor + 0` to `array + 0x40` is tested with unrelated link placement so matching image addresses cannot conceal incorrect symbolic arithmetic.

On MSVC, `dumpbin` inspects generated objects and Microsoft's linker produces two PE32 images. The checker reads maps and relocated bytes; it never runs those images. Repeated objects must be byte-identical, and rebinding back must restore the original object. Non-MSVC parser-only mode does not establish Microsoft linker compatibility or full host support.

For manual writer inspection, [`diffzilla_fixture_driver`](../../tests/fixture_driver.cpp) writes to a new directory whose parent already exists:

```powershell
./build/native/Release/diffzilla_fixture_driver.exe ./build/native/manual-fixtures
```

CTest uses temporary output directories under the build tree for this workflow. Save any artifacts you need under an ignored directory.

## Compiled ground-truth fixture

```powershell
ctest --test-dir build/native -C Release -R '^ground_truth_workflow$' -V
```

[`ground_truth_fixture.py`](../../tests/ground_truth_fixture.py) compiles freestanding C, builds synthetic import libraries from `.def` source files, and links with no CRT or Windows import-library dependency. Imports, code/data placement, tables and compiler-object symbols are generated test facts, not extracted proprietary resources.

[`derive_ground_truth.py`](../../tools/derive_ground_truth.py) constructs a native answer-key project from those exact compiler objects, map and image. It is developer tooling, not an application importer and not a way to overwrite an edited project. It refuses constructs it cannot derive. The workflow checks the named source constructs independently, computes compiler-dependent counts at runtime, exports one whole-project package, verifies every unit, seeds a separate bare project, and measures scan/discovery against the answer key.

[`tests/profiles/ground-truth.toml`](../../tests/profiles/ground-truth.toml) is the public synthetic suite profile. It intentionally has no fixed compiler-dependent counts; the workflow derives a temporary profile with those counts. The workflow imposes no score threshold.

## Optional VC6 saved-diff loop

`python -B tools/verify_vc6_diff_loop.py --help` lists the required explicit compiler, linker, CLI and new output paths. Add the historical compiler's DLL directory with `--bin-dir`. Normal CTest does not require VC6. The harness first compiles a freestanding `_MSC_VER == 1200` guard and refuses a different compiler; selected executable hashes and exact commands are recorded in `results.json`. This developer harness builds the freestanding sources under `tests/fixtures/diff-loop` plus the switch-label fixture in both `/O2` and `/Od`, derives a new mapping from the actual objects and linker map, and sets the mapping's toolchain profile to `msvc6`.

For each variant, ten ordinary functions and a BSS symbol must compare exactly with confirmed extents and placement. A saved mapping-name error must lower the score. Repair must restore the original report and mapping bytes. The harness verifies the package for each source module and checks that the generated artifacts did not change. It reports unconfirmed ordinary data and unreviewed switch storage separately.

`python -B tools/verify_vc6_linked.py` takes the same explicit tool paths and compares
executables linked with VC6. It links the same sources three
times: an original, an identical relink and a relink with `math` rebuilt at `/Od`.
It then compares both relinks with the original through the MAP and a unit-bound
input manifest. The identical relink must differ only in `COFF.TimeDateStamp`,
with every reviewable unit exact. The rebuilt unit must be the only one whose
verdict changes. Units without reviewed switch storage or data extents must stay
incomplete instead of being scored as exact.

`python -B tools/verify_mixed_relink.py --profile msvc5|msvc6` takes explicit
`--compiler`, `--linker`, `--cli` and a new `--work-dir`. It relinks an exported
object with a real compiler object that duplicates one inline function: a plain
contribution must fail with `LNK2005`, and the same contribution marked COMDAT
must link with section bytes equal to the original. `comdat_link_probe` checks
the recorded VC5/VC6 COMDAT link observations made by `tools/probe_comdat_link.py`
without a historical toolchain. See [Relink with rebuilt objects](../manual/exporting.md#relink-with-rebuilt-objects).

`python -B tools/verify_toolchain_environment.py --profile msvc5|msvc6 --root INSTALL_ROOT`
takes `--cli` and a new `--work-dir`. With `--vcvars SCRIPT` it runs that script once
under `cmd` and requires every variable it changes to equal the derived value.
It then compiles a `<windows.h>` source with only the derived environment. The
portable `toolchain_environment` test and the `gui_build` case
`derived_toolchain_environment_fills_overrides_only` need no historical toolchain.

`python -B tools/verify_variant_link.py` takes the same explicit tool paths. It
links a real image without `/MAP` and a `/MAP` variant, checks that they differ
only in the COFF timestamp, and checks that linked comparison accepts the
variant MAP only through `--variant-exe` with the `coff_timestamp` rule. The
portable `diff_linked_workbench` test covers the same proof on a synthetic image.

Add `--incremental-driver` with the built `diffzilla_diff_incremental_tests` path to run the retained/full input matrix against each real VC6 variant. The default `diff_incremental` CTest uses a source-generated portable fixture and needs no historical compiler. It reuses the rebuilt object and Listing state across 96 seeded edit choices, full Undo/Redo chains and alias changes, comparing every input field and complete token-row result with a contiguous `ProjectEditor`, fresh Listing and reloaded object. Automatic-pair admission is checked separately from the explicitly selected rebuilt definition. Retained old revisions must remain unchanged, and prepared save files/identities must agree.

The matrix checks that common native edits and previews avoid full project materialization. It counts Save preparation and alias callback replay separately.

## Native export verification

[`verify_export.py`](../../tools/verify_export.py) and [`verify_export_suite.py`](../../tools/verify_export_suite.py) verify **native scope** against a saved project, original image and generated package; no private input is required.

```powershell
python -B tools/verify_export.py --self-check
python -B tools/verify_export.py --project "<saved-native-project>" `
  --export "<published-package>" --image "<matching-original-image>" `
  --module "<exact-module-id-or-unique-name>" --report "<new-report-file>"
```

Supply the module explicitly. The verifier parses COFF and checks every declared unit, artifact and diagnostic. It checks exact symbol joins and package hashes, then evaluates saved symbolic intent separately from the original encoded bytes. It rejects semantic corruption even when file hashes match. It prints JSON to stdout. `--report` also creates a new file outside the input directories.

To audit a generated compiled-fixture project with the public profile:

```powershell
python -B tools/verify_export_suite.py --cli "<built-diffzilla>" `
  --project "<derived-ground-truth-project>" --image "<generated-fixture.exe>" `
  --profile tests/profiles/ground-truth.toml --out "<new-suite-directory>" `
  --whole-project
```

These placeholders refer to artifacts from the same fixture generation, not arbitrary projects. The output parent must exist and the new directory must be outside input trees. The runner exports twice, requires identical package bytes, audits each selected unit, records snapshot/image/tool/profile identities, and verifies inputs stayed unchanged. `--whole-project` audits cases in one package; without it the runner uses separate module exports.

Profile schema is integer `schema_version = 1` and a nonempty `[[module]]` list. Each case has a unique `name` selector and `expected = "pass"` or `"blocked"`. Optional `counts` are nonnegative integers. Blocked cases require exact unique `errors` entries of `code` or `code ENTITY_ID`; only blocked cases may list errors. Unknown keys and repeated resolved module IDs fail.

With `--rebuilt-root`, the suite checks that each selected module's rebuilt object is copied into the package unchanged. Rebuilt inputs must correspond to the selected modules. Package pairing does not run a comparison.

## Limits of the tests

Process termination and injected file failures exercise the cooperative journal. Storage-device power loss is outside the suite. Compiler fixtures cover known functions. They do not prove recovery of arbitrary function boundaries, ownership or rich types. GUI tests exercise specific interactions with controlled settings.

For local checks on your own inputs, use new output paths and an isolated mapping copy if the check edits it.
