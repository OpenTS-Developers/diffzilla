# CLI reference

The CLI supports only revision 2 projects. Their `project.toml` declares `format = "diffzilla-project"` and `revision = 2`. See [project format](../reference/project-format.md) and [building](../development/building.md).

```text
diffzilla                         # print help
diffzilla --help
diffzilla --version
diffzilla new NEW_DIRECTORY --image EXE [--name NAME]
diffzilla toolchain-env INSTALL_ROOT --profile msvc5|msvc6 [--format text|json]
diffzilla toolchain-env SCRIPT --capture [--arguments TEXT] [--format text|json]
diffzilla type-build COMPILE_COMMANDS --profile msvc5|msvc6 --out DIR (--file SOURCE | --record INDEX)
                 [--compiler EXE] [--project-root DIR] [--headers LIST] [--coordination DIR] [--timeout SECONDS] [--approve FINGERPRINT]
diffzilla msdev-import PROJECT.dsp|EXPORTED.mak [--configuration NAME] [--compile-commands NEW_FILE] [--format text|json]
diffzilla record-build PROGRAM --real-tools DIR --log NEW_FILE [--arguments TEXT] [--directory DIR]
diffzilla record-log LOG [--compile-commands NEW_FILE] [--batch NEW_FILE.cmd] [--makefile NEW_FILE.mak] [--cmake NEW_DIR] [--format text|json]
diffzilla diff-deltas PREVIOUS_REPORT CURRENT_REPORT [--format text|json] [--row-limit 0..100000] [--fail-on-regression]
diffzilla inspect PROJECT [--module NAME_OR_ID] [--reloc ID]
diffzilla seed PROJECT --image EXE [--preview]
diffzilla import-names PROJECT --image EXE --library LIB [--preview]
diffzilla record-sizes PROJECT --image EXE [--module NAME_OR_ID] [--preview]
diffzilla align PROJECT --image EXE [--module NAME_OR_ID] [--rebuilt-root DIRECTORY] (--preview | --contribution ID[,ID...])
diffzilla literal-names PROJECT --image EXE [--module NAME_OR_ID] [--preview]
diffzilla generated-roles PROJECT [--export-naming] [--module NAME_OR_ID] [--image EXE --rebuilt-root DIRECTORY] (--preview | --symbol ID[,ID...])
diffzilla link-inputs PROJECT --map MAP [--rebuilt-root DIRECTORY] [--library-root DIRECTORY]... [--out NEW_JSON]
diffzilla replicated PROJECT [--image EXE] [--group ID_OR_LINKAGE [--adopt ACKNOWLEDGEMENTS | --withdraw] [--preview]]
diffzilla discover-function PROJECT --image EXE --rva ADDRESS
diffzilla sweep PROJECT --image EXE --rva ADDRESS [--to-boundary]
diffzilla scan PROJECT --image EXE (--module NAME_OR_ID | --contribution ID | --rva START --end END) [--preview]
diffzilla edit PROJECT --changes REQUEST.toml [--image EXE] [--preview]
diffzilla undo PROJECT --change CHANGE_ID
diffzilla convert-relocations PROJECT [--preview]
diffzilla recover PROJECT
diffzilla repack PROJECT --out NEW_DIRECTORY
diffzilla check PROJECT [--module NAME_OR_ID] [--image EXE] [--full]
diffzilla rebind PROJECT --reloc ID --to SYMBOL_OR_CONTRIBUTION_ID
diffzilla export PROJECT --image EXE --out NEW_DIRECTORY --module NAME_OR_ID [--rebuilt-object OBJ]
diffzilla export PROJECT --image EXE --out NEW_DIRECTORY --all [--rebuilt-root DIRECTORY]
                 [--mode physical|unfolded] [--comparison-unit ID[,ID...]] [--emission ID[,ID...]]
diffzilla export-resources PROJECT --image EXE --out NEW_FILE [--report NEW_FILE]
diffzilla folds PROJECT --family fold-group|fold-member|comparison-unit|fold-emission|fold-choice
                [--id ID] [--group ID] [--member ID] [--unit ID] [--reference ID] [--search TEXT]
                [--status STATUS] [--offset N] [--limit 1..256]
diffzilla fold-verify PROJECT --group ID --image EXE [--expected-digest DIGEST [--preview]] [--offset N] [--limit 1..256]
diffzilla diff - --target package:DIR --all|--unit ID --rebuilt-root DIR [--image EXE] [--mask-file MASKS_CSV] [--report NEW_FILE]
diffzilla diff - --target package:DIR --unit ID --rebuilt-object OBJ --symbol ID_OR_LINKAGE [--image EXE]
               [--type-pdb PDB] [--data-scope auto|record|allocation]
diffzilla diff PROJECT --image EXE --all|--unit ID [--rebuilt-root DIR] [--library-root DIR]... [--cache DIR] [--format text|json] [--fail-under 0..100]
diffzilla diff PROJECT|- --mode linked --image ORIGINAL --rebuilt-exe EXE [--map MAP [--variant-exe VARIANT_EXE] [--link-inputs MANIFEST_JSON]] [--mask-file MASKS_CSV] [--resource-inputs JSON] [--masks on|off]
               [--require raw-file|raw-image|masked-file] [--mask-rules NAME,...|none] [--confirm-large-rules NAME,...|none]
               [--format text|json|todo] [--row-limit 0..8192] [--report NEW_FILE]
               [--all | --unit OBJECT_ID | --symbol SYMBOL --link-input ID [--unit OBJECT_ID] [--base-symbol LINKAGE]]
               [--score strict|code-only] [--fail-under 0..100] [--padding ignore|report|objdiff] [--show-padding]
diffzilla diff PROJECT --image EXE --mode image (--rebuilt-root DIR | --rebuilt-object OBJ_OR_LIB) [--locate] [--format text|json] [--report NEW_FILE]
diffzilla diff PROJECT --image EXE [--rebuilt-object OBJ] --symbol ID_OR_LINKAGE [--module NAME_OR_ID] [--unit NAME_OR_ID]
               [--base-symbol LINKAGE] [--type-object OBJ] [--type-pdb PDB] [--data-scope auto|record|allocation]
               [--format text|json|unified] [--fail-under 0..100] [--score strict|code-only] [--row-limit 0..100000]
diffzilla diff PROJECT --image EXE (--symbol ID_OR_LINKAGE | --range RVA+SIZE) (--against-symbol ID_OR_LINKAGE | --against-range RVA+SIZE)
               [--module NAME_OR_ID] [--format text|json|unified] [--fail-under 0..100] [--score strict|code-only]
diffzilla names-list PROJECT --image EXE --file NAMES.csv (--preview | --apply [--confirm-uncalled-functions]) [--rename-ticked] [--format text|json]
diffzilla create-module PROJECT --image EXE --rebuilt-root DIR (--object PATH | --all) (--preview [--preview-file NEW_FILE] | --apply [--include-ticked FILE])
diffzilla move-symbol-owner PROJECT --image EXE --rebuilt-root DIR --object OBJECT_KEY --symbol SYMBOL (--preview | --apply)
diffzilla mark-not-in-original PROJECT --object OBJECT_KEY --symbol SYMBOL [--note NOTE]
diffzilla unmark-not-in-original PROJECT --object OBJECT_KEY --symbol SYMBOL
```

Brackets/parentheses/placeholders above describe syntax; do not type them. Only `--library-root` can repeat where shown.


`PROJECT` is a directory containing `project.toml`. Module arguments accept an exact stable ID or a unique module name. Other entity arguments use exact IDs, not names. Executable and rebuilt-object arguments are local filesystem paths, not stored project settings. `--rebuilt-object` is optional. With no arguments the CLI prints help and returns 0; standalone `--help` and `--version` also return 0. Ordinary `--rva`/`--end` options use hexadecimal RVAs (with or without `0x`, at most eight digits), not VAs or decimal interpretation. Exactly one scan scope is a native semantic requirement: conflicting/empty scopes return 1, while missing or malformed range endpoints return 2. Unknown or missing arguments and repeated single-use options fail with exit status 2. Invalid metadata, I/O failures, and failed exports return 1. `check` returns 3 when loaded knowledge has semantic errors and 0 when it has only warnings or none. Inspection remains available for projects with unresolved facts.

`--against-symbol` and `--against-range` compare two parts of the original image with each other, through the saved mapping, with no rebuilt object, unit or mask ([comparing two original definitions](../manual/diffing.md#compare-two-original-definitions)). A range is `RVA+SIZE` in hexadecimal with a nonzero size. It must lie inside one contribution or outside all of them; a malformed range, or one across a contribution boundary, returns 1.

Package comparisons use `diff - --target package:DIR --unit ID --rebuilt-object OBJ --symbol ID_OR_LINKAGE`.
The project-position placeholder is not opened. `--image` is optional for package mode; it verifies the original image identity and selected initialized bytes.
Package mode uses default comparison criteria and no project pairs. `--target saved` explicitly selects the ordinary saved-project mode.
`--unit` also selects a saved-project comparison unit by ID or unique name. It is required for a physical symbol when its module has several TUs. The selected unit must own the physical layout; a non-owning TU requires an emitted occurrence instead. An emission must agree with the selected unit. Package comparisons reject `--module`. JSON records source provenance, criteria and threshold policy.
Revision 2 package reports use the package's mapping identity and report a null `project_digest`. Storage envelopes and ordinary-data views reuse declarations only for the exact captured object hash; a different object still needs its own extent and range evidence. Unknown view extents remain unconfirmed. A view containing only part of a relocation word includes original bytes but stays incomplete for symbolic comparison. `annotations` carries informational qualifications separately from incomplete-input `diagnostics`. The Symbol page opens a package read-only with **Open export package…**.

For a saved-project or package single-symbol comparison against a rebuilt object, `--type-pdb PDB` supplies the VC5/VC6 type-server PDB for that object. In a saved-project comparison the explicit path overrides the unit's configured PDB. `--type-object OBJ` supplies a separate [CodeView type hint](../manual/diffing.md#build-types-beside-the-real-build) for a saved-project comparison.

Use `--data-scope auto|record|allocation` to choose which data bytes a single-symbol comparison against a rebuilt object scores. The default `auto` uses the logical record when both sides have confirmed record bounds and uses the full allocation when only allocation bounds are available. `record` requires the logical record view. `allocation` includes all captured data bytes, including trailing bytes. The score threshold applies to the selected scope.

For linked comparisons, `--format todo` prints a text report that groups likely causes and accounts for differing file bytes. It reports raw byte identity and uses MAP and object evidence when supplied. It covers the whole image, so omit `--symbol`. Use `--report NEW_FILE` to also save the output. See [linked comparison To do reports](../manual/comparing-linked-executables.md#list-what-stands-between-you-and-a-byte-identical-file).

## Exit status

| Status | Meaning |
|---|---|
| `0` | Success/help/version; `check` has no errors; whole-project export has no blocked unit |
| `1` | Malformed metadata/review/source, image mismatch, stale review/save, semantic operation refusal, I/O or failed named-module export |
| `2` | Unsupported command/options, repeated/missing argument, invalid mode/option pairing, malformed CLI RVA/paging/publication-token syntax |
| `3` | Loaded semantic errors from `check`, a published whole-project package with blocked units, or a failed diff threshold/completeness or linked-identity gate |

Inspection does not turn unresolved diagnostics into an exit-3 gate. Warnings alone do not fail check/export. New project/output directories are never overwritten. Native scope validation can fail with 1 after syntactically valid arguments; it is distinct from option parsing.

## Recorded builds

```text
diffzilla type-build COMPILE_COMMANDS --profile msvc5|msvc6 --out DIR (--file SOURCE | --record INDEX)
                 [--compiler EXE] [--project-root DIR] [--headers LIST] [--coordination DIR] [--timeout SECONDS] [--approve FINGERPRINT]
diffzilla msdev-import PROJECT.dsp|EXPORTED.mak [--configuration NAME] [--compile-commands NEW_FILE] [--format text|json]
diffzilla record-build PROGRAM --real-tools DIR --log NEW_FILE [--arguments TEXT] [--directory DIR]
diffzilla record-log LOG [--compile-commands NEW_FILE] [--batch NEW_FILE.cmd] [--makefile NEW_FILE.mak] [--cmake NEW_DIR] [--format text|json]
```

On Windows, `record-build` puts copies of `diffzilla-record.exe` first on the
child's `PATH` as `cl.exe`, `link.exe`, `lib.exe` and `ml.exe` for the tools
present in `DIR`. It creates the log at `--log` and removes the stand-in directory
when the build ends. Install `diffzilla-record.exe` beside `diffzilla.exe`.
The command streams the build's output and returns its exit status. Tool calls
by absolute path bypass the stand-ins. Run MSDEV with `/USEENV` so it takes
`PATH` from the environment and finds the stand-ins.

`PROGRAM` is the absolute path to a build program such as `nmake.exe` or
`cmd.exe`. The command splits `--arguments` using Microsoft C runtime rules
and passes each argument separately. Put shell syntax such as `&&` in a batch
file and run it with `--arguments '/d /c "build.cmd"'`. Run from a prepared shell
or apply a captured toolchain environment first. The build inherits that
environment with the recording settings added.

For manual setup, place the stand-ins in a separate directory first on
`PATH`. Set `DIFFZILLA_RECORD_LOG` to an absolute log path and
`DIFFZILLA_RECORD_REAL` to the absolute directory of the real tools. A missing
setting, unsupported tool name or path back to the stand-in exits with 9009
before launching the tool.

Each invocation appends one `diffzilla.tool-invocation` version 1 JSON line.
It records the real tool, working directory, raw command tail, parsed arguments,
response files, environment and exit code. The stand-in reads command-line
`@file` arguments before launching the tool. It reads UTF-16LE with a byte-order
mark and the Windows ANSI code page otherwise. The record gives an error in
place of the text for unreadable files and files larger than 4 MiB.
The captured variables are `CL`, `_CL_`, `INCLUDE`, `LIB`, `LIBPATH`, `LINK`,
`_LINK_`, `ML`, `_ML_` and `PATH`. Unset variables are null.

`record-log` parses captured response text and tool-option variables using
Microsoft C runtime quoting rules. The tool's variables determine whether
environment options go before or after the command-line options. The report
gives a reason for each skipped invocation, including failed calls and calls
with nested or uncaptured response files.

A successful `cl` or `ml` call yields one compile database entry per source.
The object path comes from `/Fo` or the source stem. Use
`--compile-commands NEW_FILE` to write these entries to a new
`compile_commands.json` for import into build review. The compile database
omits the recorded environment.

The JSON report uses schema `diffzilla.recorded-build` version 1. For `link`
and `lib`, the report gives the expanded arguments, inputs in command order
and `/OUT:` when present. A `cl` call without `/c` reports its implicit
link as a note.

## Native commands

Without `--symbol`, `diff --all` or `diff --unit ID` emits a saved-project aggregate report. `--rebuilt-root` resolves each unit's object path; one unit may use `--rebuilt-object` instead. Configured paths remain available. JSON uses the native `diffzilla.diff-report` schema and records stable identities, effective criteria, input/build hashes and unique physical coverage. Missing definitions and uncertain extents prevent a successful threshold gate. Package aggregates use `--target package:DIR` with an explicit rebuilt root/object and no source project. Their root resolves the recorded `objects/...` paths. Default criteria apply; project settings are unavailable. An optional image verifies captured backing. Package report output must be outside the input package. `--report NEW_FILE` atomically publishes the same output and refuses an existing destination; the parent must exist. A failed score gate still publishes its report. The option currently requires aggregate mode. See [native reports](#report-output).

`--cache DIR` caches saved-project aggregate reports between runs, one file per input set; `.local/diffzilla/diff/cache` in the project is a good place. A cached report is used only when all of these are unchanged: the project files, the original image, every report option, the bytes of each unit's resolved object, archive and PDB (including which of them are missing), and the `diffzilla` executable itself. The output is then byte-for-byte what a new comparison prints, and stderr says `Native report reused from the cache.` Output format, `--fail-under`, `--score` and `--report` apply after the cache and do not change its key. A damaged entry counts as a miss and is replaced. `--type-pdb-map` and `--discover-type-pdb` reports are not cached. The directory is created when needed and never cleaned; delete it to drop old entries.

When the whole report misses, `DIR/units` still saves the comparison for each unit, keyed by the same image, options and executable plus that unit's own object, archive and PDB bytes. Instead of the whole project, a unit's key includes the project files other than contributions, symbols and references, and the saved rows of those that the unit reads. These are its module's contributions and any contribution overlapping them, their symbols, the references that touch them, and the targets of those references. The names the unit's objects use are looked up again when it is replayed, so a unit also misses when one of its names now resolves to a different mapped symbol. A project that uses folded contributions, or a project feature other than absolute references, generated-symbol roles, library modules and toolchains, keys every unit by the whole project instead. A later run then recomputes only the units whose inputs or rows changed and takes the rest from the unit cache; stderr says `Unchanged units taken from the unit cache: N`. The result is the same report a full recomputation prints. A unit that reaches a report-wide limit (aggregate counts, retained memory or a capture budget) is never saved, and if a replayed report reaches one, the report is computed again without the unit cache.

A unit whose module has a [library record](project-format.md#library-modules) compares with that archive member. The archive is read from `--library-root DIR`, then the unit's configured path, then the rebuilt root; the member is the recorded one or the module's object file name. Report rows carry `library`, and the report adds `decompilation` totals (project units only) and `library` totals (null without library modules) beside the overall summary.

`diff --mode image` is image mode (Mode B). It reads every `*.obj` and `*.lib` below `--rebuilt-root`, or one object or archive, and pairs each rebuilt definition with a mapped symbol anywhere in the project: by a reviewed unit-scoped manual pair (`diff/pairs.csv`) first, otherwise by exact linkage name, then by the anonymous-namespace key (`?A0x########` hashes differ per build). Rows record `pairing_rule`. Statics pair only inside the module whose configured object path matches the input; an archive member named by a library module record speaks for that module. Each paired definition is scored against its mapped extent. Functions whose mapping extent is inferred (to the next symbol) follow the [padding rule](../manual/diffing.md#padding-after-a-symbol); rows record `extent` as `mapped`, `inferred` or `provisional`, and the summary counts `provisional_extents`. When the original and rebuilt bytes have the same size and agree outside every relocated field, each rebuilt DIR32 or REL32 field that the mapping has no reference for is decoded from the original: a branch landing on a mapped symbol start, or an absolute operand inside a mapped symbol of known size, becomes an observed provisional reference. Observed references never compare equal; rows list them under `observed` (offset, type, target symbol and addend), and the summary counts `observed_references`. A non-COMDAT external defined by one module's object but mapped in another module is an ownership disagreement with the suggested module; a COMDAT copy is only "defined elsewhere". Mapped functions and data of a supplied module that no input defines are reported as not built; labels and tables inside code and numbered compiler names (`$T12`, `$L34`, `_$E1`, `$S<n>` static locals) are excluded, because every build renumbers them. Unreadable inputs are listed, never treated as empty. A definition whose function-storage proof reaches its proof limit is reported as incomplete with that diagnostic; the image report's own input, row and mask limits still end the report. A single `--rebuilt-object` without a known input unit has no inferred module ownership. JSON uses version 3 of the `diffzilla.image-report` schema. The command never builds, and it changes nothing. `--locate` adds up to three candidates to each unpaired rebuilt function: mapped functions that no input paired, compared over their mapped extents, and code in executable storage that no contribution owns (each gap start, and each address after a return and fill). Candidates are ranked by instruction-shape similarity (mnemonics, operand kinds and registers; immediates, displacements and relocated values are ignored), and near-equal shapes are ordered by the comparison kernel's strict score, which also compares reference targets by name. Candidates below 50% similarity are dropped. Identical candidates are marked `tied`; Locate never chooses between them. An unmapped candidate's size covers the instructions compared, not a discovered extent. `overview` classifies every section byte as `matched`, `differing` (compared but not proven matched, including incomplete or extent-unconfirmed scopes), `mapped` (owned by a contribution but not compared) or `unmapped`, as coalesced RVA ranges; a byte takes the strongest state covering it, and `summary.overview_bytes` totals them. The text output prints those totals. Paired data uses independent logical/allocation scopes where supported. Data never inherits an original extent from the rebuilt size. Each scoped row includes `allocation_target_bytes`, `allocation_base_bytes`, `allocation_strict_percent` and `data_record_scope` version 2. Original unclassified tails remain in overview coverage; rebuilt-only tails remain in allocation measurements. A 100-percent score with uncertain bounds has state `extent-unconfirmed`; equal confirmed content with different placement is `placement-only`. The summary counts these separately from `matched`. Effective criteria, padding policy and configuration/settings digests accompany every report. Raw and policy scores, extent sources, diagnostics and padding observations remain separate. Per-unit PDB selection uses configured input or library contexts, or an explicit single-input unit as described below. Locate continues to search functions only.

Image mode accepts `--masks on|off` for the selected saved project's listed decisions. Without an override, it uses that source's mask policy. Schema 3 preserves the unmasked `strict_percent`, `code_only_percent`, `state`, exact counts and `overview` under the selected padding policy. It adds `effective_strict_percent`, `effective_code_only_percent`, `effective_state`, `masked` and per-row `mask_binding`. `summary.effective_states` counts these states separately. A `masked-match` does not become a raw exact match; an `all-masked` scope has null effective percentages. Data allocations also include `allocation_effective_strict_percent` and `allocation_effective_masked` alongside the unmasked measures.

The top-level `masking` registry lists definitions, notes, observed coordinates, conservative usefulness and full-allocation own-byte unions by kind. Unit-bound decisions require the actual supplied input unit; unknown or ambiguous input context cannot borrow the target owner's unit. Rebuilt symbol anchors use the same accepted pairings as the rows. File masks use actual object or archive-container offsets, and COFF offsets never become RVAs. `settings` records the effective mask policy and its source. `--padding` also overrides the saved image comparison policy. Neither option changes project files. Coverage version 1 adds `effective_overview` and `summary.effective_overview_bytes`, separate from the unmasked partition. It covers the same union of PE sections, using `matching`, `differing`, `excluded`, `mapped` and `unmapped` states. A byte is excluded only when every captured comparison covering it excludes it. Remaining matching content creates no new logical exact credit. Rows report actual `captured_target_rva` and `captured_target_bytes`. Unclassified original allocation tails stay differing unless explicitly excluded; counterpart exclusions follow actual alignment. The report records `coverage_version` and its policy, and text output includes both totals. PE headers, overlays and rule masks are not supported by this symbol scan. External `--mask-file` input is available for package aggregate reports and linked mode; it remains refused in image symbol-scan mode.


`toolchain-env SCRIPT --capture` runs a vendor setup script such as `vcvars32.bat` once, through `cmd.exe` on Windows, and lists the variables it set, changed or removed compared with the same shell without the script. This runs the script, so it is a separate, explicit option; `--profile` derivation runs nothing. `--arguments` is passed after the script name, for example `--arguments x86`. The script path must be an absolute `.bat` or `.cmd` path, and the path and arguments must be printable ASCII without `%`, `"`, `^`, `&`, `|`, `<` or `>`. Captured values must be ASCII. The output also gives the script's exit status and what it printed. JSON uses schema `diffzilla.toolchain-environment-capture` version 1, with removed variables as `null`. Run it again after the script changes.

`record-log` replay options use the invocations from a [recorded build](#recorded-builds). `--batch NEW_FILE.cmd` writes a script that replays the recorded build without diffzilla: each successful invocation, in order, changes to its recorded directory, sets its recorded variables, and runs its recorded real tool with its recorded command line. The script stops with the first failing tool's status. Each captured response file is written beside the script as `NAME.INVOCATION.N.rsp`, and the command line uses that copy, so temporary files the build deleted are not needed. Invocations that failed when recorded are left out as comments. The command refuses an existing script or response file, an uncaptured response file, a file name other than letters, digits, `-`, `_` and `.`, and directories, variables or command lines that a batch file cannot carry unchanged (control characters, or a double quote in a directory or tool path). The recorded `PATH` still starts with the stand-in directory, which no longer exists by then. `--makefile NEW_FILE.mak` (an absolute path) writes an NMAKE makefile with one rule per successful invocation. Each rule's target is the invocation's output (`/Fo` or the source's object name, or `/OUT:`), and its step is a `NAME.INVOCATION.cmd` script beside the makefile that does what the batch script does for that invocation. A compile depends on its source and, for C and C++, on the existing headers an `#include` scan finds through the recorded `/I` directories and `INCLUDE` (not with `/X`). The scan ignores conditionals, so it can only over-approximate. Archives and links depend on their inputs that exist as files or are built by another rule, so a library found through `LIB` is not a prerequisite. `.SUFFIXES:` clears NMAKE's inference rules. The command also refuses an invocation with several outputs or none, two invocations that build the same file, and more than 200000 files read by the scan. It writes the steps and response files first and the makefile last. `--cmake NEW_DIR` creates that directory and writes the same rules into it as a `CMakeLists.txt`, with one `add_custom_command` per invocation and a `replay` target, built by default, that depends on every output. The steps are `replay.INVOCATION.cmd`. The project enables no languages, so configuring it needs no compiler. It also refuses a path holding `;`. Under a Visual Studio generator a new build tree reruns every step once, and MSBuild's up-to-date check ignores outputs under `%TEMP%`.

`diff-deltas` compares two saved-project JSON reports (`diff PROJECT ... --format json --report NEW_FILE`) of the same project, mode and original image, usually written before and after a build. Symbols pair by unit and report entry ID. Entries for rebuilt definitions with no mapped counterpart pair by rebuilt name instead, because their entry IDs are rebuilt symbol indexes that move whenever the object changes. Each changed symbol is `newly-exact`, `lost-exact`, `improved`, `regressed`, `added` or `removed`. Strict scores decide improved or regressed, with the code-only score breaking a tie, and a symbol that gains a score counts as improved. Rows are ordered by change, then entry ID, and `--row-limit` (default 8192) bounds them without changing the counts. Changed mapping, criteria, scope or toolchain between the reports is listed under `context_changes`, because those deltas then reflect more than the build. Text shows scores truncated to two decimals, never rounded up. JSON uses schema `diffzilla.diff-score-deltas` version 1. `--fail-on-regression` returns 3 when any symbol regressed or lost its exact match. Reports of other projects, modes or images are refused with status 1; nothing is written.

`diff` compares one saved mapped symbol with a rebuilt ordinary i386 COFF definition; it never builds or changes either input. The target accepts a stable symbol ID or an unambiguous raw linkage name, optionally narrowed by module. `--base-symbol` overrides a saved manual pair; `--rebuilt-object` overrides the configured unit path. Saved independent criteria apply. Text and JSON contain both scores and incomplete/extent/placement state; JSON also records image/object hashes, project/mapping digests and effective criteria. `--row-limit 0..100000` includes a display prefix, default 8192; zero omits rows without omitting analysis. JSON records `row_count`, `rows_complete` and the effective `row_limit`. Analysis `complete` is separate from row coverage. Without a threshold, differences return 0. `--fail-under` returns 3 for a missed score, incomplete input, unconfirmed extent or placement mismatch. See [diffing](../manual/diffing.md) for supported behavior and limitations.

`new` creates a project in a directory that must not exist, with an existing parent directory. It parses the executable, writes the image identity and one logical section per placed PE section, and owns nothing else; `--name` defaults to the executable's file stem. `seed` adds the import address table as a logical section and one external symbol per imported function, as one undoable group with a change receipt. Both are described by [project format](../reference/project-format.md). `seed --preview` prints the same file and entity plan as `edit --preview` and writes nothing. Seeding refuses an executable that does not match the project, one without imports, and a table any existing symbol or allocation already claims, so running it twice is an error rather than a duplicate.

`import-names` renames seeded import address table symbols to the linkage names an i386 import library defines, such as `__imp__GetStdHandle@4` for `__imp__GetStdHandle` or `__imp__socket@12` for the ordinal placeholder `__imp__WSOCK32_23`. It reads both VC6 short-import records and VC5 long-format import objects. Each import matches by DLL name (case-insensitive) and by the library's import name or ordinal. A rename needs exactly one proposed name, and that name must not already belong to another symbol. Unmatched, ambiguous, conflicting and current imports keep their names and are listed. Renames keep symbol IDs, and they are one undoable group with a change receipt. The library digest becomes a `LIB#import-names` source, with one `import-name` evidence row per rename. Run it once per library; with `--preview` it writes nothing. The command never links, extracts or executes objects in libraries.

`record-sizes` sets the size of unsized MSVC RTTI records that the project's `msvc5` or `msvc6` toolchain profile fixes: `??_R1` base class descriptors (24 bytes), `??_R3` class hierarchy descriptors (16) and `??_R4` complete object locators (20), using the confirmed name grammar. A size is set only when the record fits its allocation, ends before the next symbol and no captured reference crosses its end. A declared size is reported as current or conflicting and never changed; a refused record reports its reason. `??_R0`, `??_R2` and vtable lengths are never guessed. Each size gets a `record-size` evidence row under an `IMAGE#record-sizes` source, in one undoable group. Without a msvc5/msvc6 toolchain the command refuses.

`align` records contribution alignments from evidence. The upper bound is the largest power of two dividing the start. Unowned bytes directly before the contribution that are fill (zeros, `int3`, or filler instructions with no effect, such as `mov eax, eax` or `lea esi, [esi+0]`) bound it below by the smallest power of two greater than their length. An unknown alignment is set when that interval is a single value, or when the rebuilt section defining the contribution's first symbol (`--rebuilt-root`, module object paths) declares an alignment inside it. A wider interval is only reported. Fill too long for any alignment, or non-fill bytes, is reported as unexplained: it may be code or data, never padding. Declared alignments are reported as current or conflicting and never changed. Stored proofs (data views, source classifications, switch and comparison storage) digest their allocations' alignment, so such proposals are reported as proof-bound and left for a deliberate re-proof. Each alignment gets an `alignment` evidence row under an `IMAGE#alignment` source, in one undoable group. These fixes are suggested or heuristic, so they are never applied in bulk: run with `--preview`, review the proposals, then apply the chosen ones with `--contribution`. Naming a contribution without a current proposal refuses. A contribution directly before those bytes counts as fill too when it has no symbol and holds nothing else, and the report shows that length as `fill N`; it is left out when it would push the lower bound past the upper, since it may then be real data.

`literal-names` checks every data symbol with a reserved `__real@` value name against the original bytes it describes, keeping the name's own encoding: VC6 extended (`__real@8@3fffa000000000000000`) or raw bits (`__real@3ff4000000000000`). A name that disagrees with the stored bits is replaced by the computed name, with a `literal-name` evidence row. This fix is verified by the bytes, so it applies in bulk. Unbacked storage, a reference field inside the value, a width that differs from the mapped size, or a computed name that another symbol already has is reported and left unchanged.

`generated-roles` proposes a [generated symbol role](project-format.md#generated-symbol-roles) for each symbol whose raw name has a recognized compiler spelling under the project toolchain: `$SG…` and `??_C@…` string literals, `__real@` float literals, `??__E`/`??__F` initializers and terminators, static locals and guards, and EH tables and funclets. Names are never demangled. A role that needs an owner gets one only when exactly one symbol of the owner kind is spelled in the name, such as `?f@@YAXXZ` in `__ehfuncinfo$?f@@YAXXZ` or the variable `?v@@3HA` for `??__Ev@@YAXXZ`. Otherwise it is reported as needing an owner. The command also reads the C++ dynamic-initializer table between `___xc_a` and `___xc_z` (the slots `_cinit` runs): each accepted reference from a slot to a function proposes that function as an initializer, whatever its name, owned by the one variable its accepted references address. Direct calls within the module are followed two levels deep, because a VC5 or VC6 slot function often only calls the helpers that construct the variable; an unsized function ends at the next symbol of its allocation; string literals, float literals and import slots are not candidates; and when several variables remain, the one addressed just before a `??0` constructor call owns it. A function it addresses while it also calls `_atexit` or `__onexit` is proposed as the terminator of the same variable. This also gives a `_$E` initializer, whose name spells no variable, its owner. Saved manual pairs (`diff/pairs.csv`) are read too: a mapped symbol whose own name spells nothing generated takes the role of the rebuilt name it is paired with, such as `data_4000` paired with `??_C@_03ABC@x?$AA@`. An owner the rebuilt name spells may be a mapped symbol paired with that name. Under the `msvc5` profile a pair with a numbered `$T` temporary proposes a float literal for 4- or 8-byte data, because VC5 uses that spelling for its float literals. A mapped symbol with a decorated source name (`?name@@...`) is not proposed as a literal; the pair is reported as conflicting. Symbols with a role are reported as recorded or conflicting and never changed. These fixes are suggested, so they are never applied in bulk: run with `--preview`, review the proposals, then record the chosen ones with `--symbol`. Each role gets a `generated-role-v1` record under an `IMAGE#generated-roles` source, in one undoable group. Naming a symbol without a current proposal refuses; record other roles with the [`generated-role`](edit-requests.md#generated-symbol-roles) edit request.

With `--image` and `--rebuilt-root`, literals also pair by content, for mappings without saved pairs. Each comparison unit's object is read from the rebuilt root, at the unit's object path or the one `diff.toml` sets. A rebuilt `??_C@` or `$SG` string, a `__real@` constant, or under `msvc5` a 4- or 8-byte `$T` temporary, pairs with a mapped data symbol of the unit's module when their original and rebuilt bytes agree, allowing a zero tail on either side, and each is the other's only match. Only symbols with a known size and no saved pair, whose names are not decorated and spell nothing generated, are candidates. A content pair is read like a saved one, by role proposals and by `--export-naming`, and is reported as `content matches rebuilt NAME`; it is not saved. The output first counts the content pairs and the ambiguous matches, and lists each unit whose object is missing or unreadable.

`generated-roles --export-naming` reviews how each symbol with a recorded role is exported, so that a [mixed relink](../manual/exporting.md#relink-with-rebuilt-objects) merges it with the compiler's copy. A saved manual pair whose rebuilt spelling has the same role, and is not a per-object numbered name, proposes that spelling as the name; a spelling another symbol already has, or two such pairs, refuses. The resulting spelling then proposes the compiler's binding. The numbered `$SG`, `$T` and `_$E` names become local, which refuses while a reference from another module targets the symbol. A `??_C@` string literal becomes external, and its allocation is proposed as COMDAT when the literal starts it and is its only external symbol; BSS, or a shared or offset allocation, is reported instead. Nothing else changes. Like role recording, it applies only the symbols named with `--symbol`, in one undoable group.

`link-inputs` drafts the [`--link-inputs` manifest](../manual/comparing-linked-executables.md#check-the-objects-used-for-the-link) for a relink from its MAP file. Each object origin in the MAP becomes one input, in MAP order:

| MAP origin | Input | `unit` |
|---|---|---|
| `unit.obj` | The object below the rebuilt root at the path of the one unit with that file name | That unit |
| `LIB:member.obj`, with a library module record for that archive and member | That member of the recorded archive below the library root | The library module's unit |
| `LIB:member.obj`, with no record | The one object member of `LIB.lib` below the library root with that file name, under the name the archive stores (LIB keeps the path it was given, such as `o2\objects\member.obj`) | None |

The rebuilt root defaults to the project's configured one, and the library root to the rebuilt root. An origin whose file does not exist, that several units or records match, or that is not ASCII is left out, because the manifest refuses missing inputs. Each one is listed on stderr with the counts. The draft pins the MAP hash. It is printed, or written to `--out`, which must be a new file. The command reads no object bytes, searches no other directories and runs nothing. Review the bindings before you use the draft.

`sweep` decodes forward from an RVA and prints the extent it proposes, the number of instructions and why it stopped: an unconditional transfer, padding, an invalid encoding, the end of file backing, a mapping boundary or the decode budget. `--to-boundary` runs past a return to the next boundary instead. It reads the executable and writes nothing. This linear API remains compatible with the service/RPC sweep methods. [Listing](../development/analysis.md) owns what a sweep stops at.

`discover-function` is a read-only inspection command. It prints reachable instruction spans, a primary storage interval, confirmed/tentative DWORD tables, call evidence, shared/detached targets, exits, uncertainty and resource limits. It follows branches and table cases while keeping ordinary callees outside function ownership. Unowned proposals stop at neighboring Function entries, allocation, logical/PE section and file-backing boundaries. An existing Code allocation is a hard storage bound; optional symbol size does not shrink it. Unknown gaps or unsupported dispatches require review. The command writes no project records and accepts no references. The GUI uses this discovery path and a separate atomic reviewed-promotion API; service/RPC schemas are unchanged.

`scan` proposes references from the decoded operands and stored data words of one module, one allocation (`--contribution ID`), or one address range (`--rva START --end END`). Exactly one scope is required. It prints how many candidates it added, how many were left unbound, and the unchanged, updated, withdrawn, differing, unproposed, skipped and unmapped counts, then the same file and entity plan as `edit`. `--preview` writes nothing. Candidates are saved as `unresolved` references with their evidence, so they block their module's export until `edit` decides them. [Listing](../development/analysis.md) owns what the analyzer proposes and what a repeated scan does.

`edit` requests can also split, merge and resize allocations, split a logical section, remove a record together with the diagnostics and evidence pointers that name it, and decide discovered references. The [grouped-edit guide](../reference/edit-requests.md) owns those operations and the whole-group overlap check they share.

`check` without `--image` validates metadata and explicitly says backing was not checked. With an image, it also checks its SHA-256, image layout, and initialized file spans; it checks updated storage records, and `--full` checks them all. A module check includes every referenced anchor's allocation, even when the anchor belongs to another module. It does not require exporting unrelated modules. Global checks retain all unresolved diagnostics; unknown recovered alignment is a warning, with alignment 1 used by the comparison export profile.

Rebinding preserves the current intended target, including deliberate differences from the input image's observed target. It computes the new signed byte addend through the same core operation used by synthetic writer tests. Selecting a contribution stores `anchor:CONTRIBUTION_ID` and emits an explicit anchor symbol when needed. One-past and negative addends are valid. Unknown anchor addresses require resolution before rebinding. The operation updates one CSV row through the journaled writer, checks for stale project changes, and returns a durable change receipt; it leaves provenance and the input observation intact. An edit that exceeds its file budget fails rather than performing a multi-file rewrite.

`repack` reorganizes saved CSV tables into coarser, stable partitions in a new directory whose parent must exist. It does not reseed IDs, change mappings, or rewrite the source project. Normal saves and rebinds preserve existing boundaries. The format caps tables at 4,096 rows and 512 KiB, with local subdivision when necessary.

`export` takes either `--module` or `--all`. `--module` publishes that one module and refuses when its gate fails. `--all` publishes every module of the project into one package: a module whose own gate fails is recorded with its diagnostics and no object, a module that owns no allocation is recorded as empty, and the rest still export. The command prints one line per module and returns 3 when any module was blocked, 0 otherwise. The package is published either way. `--rebuilt-object` specifies one file and belongs to `--module`; `--rebuilt-root` specifies a directory searched for each module's `object_path` and belongs to `--all`, where a missing file leaves that unit without a comparison side.

Export validates the dependency closure before reading contribution bytes or publishing output. Each contribution becomes one COFF section. BSS preserves allocation size with a zero raw-data pointer. Referenced external symbols stay external; their known input RVAs remain provenance, not invented object definitions. Unknown historical alignment is recorded separately from the emitted fallback.

The output directory must be new. Generation uses a private sibling directory, then publishes the complete result. Existing output is never overwritten. Repeated exports of the same project, image, writer version, and optional rebuilt object produce identical files.

Both forms write the same package shape; a single module is one unit row rather than a different layout. The package contains `export.toml`, objects under `objects/`, and bounded CSV tables for units, contributions, symbols, exact object-symbol joins, and validation diagnostics. Each unit row carries its module identity and name, its result, its object path and hash, its error and warning counts, and its rebuilt object when one was supplied. Every row of the other tables identifies the unit it belongs to, so a reader can join per-module results without reopening the project. The manifest records the export scope and the number of units exported, blocked and empty. A join uses the object SHA-256 and the raw COFF symbol-table index, including auxiliary slots; it is not an objdiff symbol-array index. The export ID hashes all package files, with the final `export_id` line omitted from `export.toml`. Files are ordered by their UTF-8 relative paths; each path and content is preceded by its byte length as an unsigned little-endian 64-bit value. This covers diagnostics and join tables as well as objects. The manifest records only checks the exporter performed. It does not claim that a generated object has been independently inspected or compared until those separate checks run.

When a rebuilt object is supplied, export copies it to `rebuilt/` under the same relative path its object uses. The package is self-contained and contains no machine-local paths.

Export artifacts and comparison reports belong in ignored directories. They are not canonical mapping data or a replacement for the report service's history.

The [architecture guide](../development/architecture.md) describes immutable loaded snapshots, editable drafts, the shared planning result, and the narrower C++ persistence API. Native files and CLI syntax are unchanged by those API boundaries.

The [edit-request reference](edit-requests.md) defines request fields; [transactions](../development/transactions.md) defines undo, local history, locking and recovery. Loading captures metadata under an OS-owned lock and recovers any pending transaction first.

## Names lists

`names-list` adds names for addresses in the original from a CSV file. A row is `address,name[,size][,kind]`. The address is a virtual address in hex (`0x` optional), not an RVA. The linkage name is copied as written; quote a name that has commas, and a name cannot contain a line break. A size, in decimal or `0x` hex, is stored for data only; a size on a function row is ignored with a note. Kind is `function` or `data`; without it, a row in an executable section is a function and any other row is data. An optional header gives the columns in any order, and other columns are ignored with a note. Blank lines and lines that start with `#` are skipped. The file must be UTF-8 text with LF or CRLF line ends.

`--preview` writes nothing. It prints the counts (to add, already in the mapping, sizes to add, skipped), any warnings, and every skipped row with its line and reason. `--apply` adds the names and missing data sizes as one saved change and prints its change ID. Accepted relocations whose destination is a newly named address are pointed at the new symbol in the same change. A row is skipped when its address is outside the original or in no section, when a `function` row is in a section that is not executable, when its address already has another name, when its name is used at another address, when it lies inside a symbol that has a size, when two rows give the same address or one name at two addresses, or when a data size runs past its section or covers another symbol. Identical rows are read once. A file with no readable row is refused with status 1.

When the list has at least 20 function rows and fewer than one in five of those addresses are called, stored or exported anywhere in the original, the list may be for another executable. `--apply` then writes nothing and returns 3 unless `--confirm-uncalled-functions` is given.

`--rename-ticked` is for the file that `diff --mode image --name-proposals NEW_FILE` writes. Rows whose `ticked` column is 0 are always skipped; with this option, a ticked row may also change the name of a symbol that has another name at that address.

`--format json` prints schema `diffzilla.names-list` version 2: the file and its SHA-256, the image base, the plan digest, `needs_confirmation`, the warnings, the counts, whether the change was applied and its change ID, and one row per line with its outcome (`add`, `rename`, `unchanged`, `add_size` or `skip`) and reason.

## Create module and symbol owners

`create-module` writes a module for an object below `--rebuilt-root` into the mapping and makes it own the object's paired symbols, except COMDATs and names that are not unique. `--object PATH` selects one object and `--all` every object. `--preview` compares the objects, prints the review as JSON and writes nothing in the mapping; it saves the comparison under `.local/create-module` in the project. `--preview-file NEW_FILE` also writes the review to a new file.

`--apply` uses the objects as the last `--preview` compared them. It writes nothing and returns 1 when no preview is stored, or when the mapping, the settings (`diff.toml` or `.local/diff.toml`), the project path, the `--rebuilt-root` or the request (`--object`, `--all`) differs from that preview; preview again. An object changed after the preview is left alone and the rest is applied. `--include-ticked FILE` applies only the rows whose `ticked` field is true in an edited preview file, for symbols and for the relocations listed under them.

`move-symbol-owner` moves the original symbol `--symbol` (a stable ID) to the module of the object `--object` that defines it. `--preview` prints the result and its warnings as JSON and saves the comparison under `.local/move-symbol-owner`. `--apply` uses that comparison and writes nothing when the mapping, the settings, the project path, the `--rebuilt-root`, `--object` or `--symbol` differs from the preview, or when that object changed after it.

`mark-not-in-original` marks a symbol of your object (`--symbol`, its linkage name) that the original does not have, so it leaves the to-do lists; `--note` stores a note with the mark. `unmark-not-in-original` removes the mark. `--object` takes the object's `object:` key or its path. Both save at once.

[Documentation index](../index.md) · [README](../../README.md)


## Reviewed folded functions

Export defaults to --mode unfolded. Configured, enabled emissions are selected
automatically. Use --mode physical for the canonical allocation layout.
--comparison-unit ID[,ID...] selects comparison units; --emission ID[,ID...]
selects enabled emissions. Each selector list is limited to 256 entries and
unknown, duplicate or incompatible identities refuse. One rebuilt object needs
one selected comparison unit. Omitted selections resolve the complete set and
record its digest in the package.

List the typed records with:
~~~text
diffzilla folds PROJECT --family fold-member --group GROUP_ID --limit 128
diffzilla folds PROJECT --family fold-choice --reference REFERENCE_ID
diffzilla fold-verify PROJECT --group GROUP_ID --image ORIGINAL.exe
~~~
Families are fold-group, fold-member, comparison-unit, fold-emission and
fold-choice. Filters are --id, --group, --member, --unit, --reference, --search
and --status; --offset/--limit provide bounded pages. The verification command
prints a read-only preview and its dependency_digest. An invalid preview returns
3. To adopt a reviewed proof, pass --expected-digest with that exact value;
--preview retains the existing guarded publication workflow. Native edit
requests containing fold-verify also accept --image ORIGINAL.exe. A stale proof
or image refuses without adoption.


Aggregate package reports accept `--mask-file MASKS_CSV` as an explicit, read-only listed-mask input (native columns, up to 512 KiB/4096 decisions; LF or CRLF). `--masks on|off` is then available for that invocation. The canonical mask digest covers LF-normalized contents and is separate from the unavailable project settings. Without a mask file, package mask overrides remain refused. Target file offsets require the optional original image; rebuilt file masks use COFF file coordinates. Symbol masks use selected captured canonical/member/emission IDs. Raw coverage and exact-match counters remain raw; effective summaries can drive the threshold while original completeness/extent/placement/pairing gates still apply. `--mask-file` is refused outside aggregate package mode and linked mode. Linked mode uses executable file/RVA coordinates and its own separate raw identity results; see [linked comparison](../manual/comparing-linked-executables.md).


Diff modes accept `--padding ignore|report|objdiff` and `--show-padding`. Ignore/Report score eligible content; Report shows established padding layout findings. The `objdiff` selection includes captured padding, with no wider extent inference yet. Show padding changes the output rows only. Saved-project defaults come from `diff.toml`; package comparisons use the explicit/default policy. JSON separates selected policy scores from `physical_comparison`, physical data statistics and probable-tail evidence. Aggregate coverage excludes omitted content once and records probable padding as a non-owning observation. Original extent, placement, completeness and pairing gates still apply.

Aggregate saved-project and package diffs accept `--type-pdb-map FILE`. Its
standalone CSV header is `unit,pdb`. Use exact comparison-unit IDs. Paths can
be absolute or relative to the CSV. The reader accepts LF and CRLF line ends.
Unknown or duplicate IDs and empty paths are refused. This override replaces
saved PDB defaults for the run. A header-only file clears them. Saved
single-symbol and aggregate CLI comparisons otherwise read each selected unit's
optional `diff.toml` `type_pdb_path`, relative to the effective rebuilt root.
`--type-pdb` is the explicit single-symbol override.
Limits are 512 KiB for the CSV, 4,096 units and 4 MiB for the captured selection.
PDB records and objects share the 512 MiB input budget. Aggregate runs share
captured PDBs by resolved path and check signature and minimum age per object.
The unit reports its object hash, separate comparison identity and selected PDB
hash when available. Refused evidence leaves known geometry visible, marks the
unit incomplete and gives it zero match credit. Masks cannot restore that credit.

`--discover-type-pdb` lets a saved-project aggregate report or an image-mode run find PDBs by itself.
A `/Zi` object identifies its type-server PDB. For each unit without a selected or
saved PDB, the report tries that recorded path when it is absolute, then the
same file name in the rebuilt object's directory. It uses the first PDB whose
signature and age match the object. The unit row (or, in image mode, the input
row) shows the PDB in `discovered_pdb`. When no PDB is found or none matches, the row reports the
object-local evidence and lists each candidate under `diagnostics`. Discovering
reports are not cached. Package reports refuse the option.

Image-mode root scans also accept `--type-pdb-map CSV` (header `unit,pdb`).
Unit IDs are exact. Relative PDB paths use the CSV directory; stored defaults
use the supplied rebuilt root. An empty map disables defaults. Configured object
paths or library/member records must establish a unique context before a PDB is
selected. Duplicate member names or library filenames do not choose a copy.

For one rebuilt file, image mode accepts `--input-unit ID` and
`--archive-member NAME|name:NAME|id:IDENTITY`. The unit is an exact canonical
comparison-unit ID and describes the input, not a filter on original pairing.
A library with an explicit unit requires one selected member. Root scans refuse
these two options. A single-file PDB map requires `--input-unit`; without a map,
that unit's saved PDB default uses its saved rebuilt root. An unbound selected
member uses only object-local evidence. Neither option changes mapping data or
builds anything.

Image report schema 2 adds context source/candidates, archive SHA-256 and member
coordinates. Build identity version 3 also covers the unit association and any
captured selected PDB hash, including refused evidence. Type refusals preserve
raw geometry without score or matched overview credit. A partial unit set is
listed in `partial_unit_modules` and cannot establish whole-module `not_built`
findings.


Linked mode also accepts `--all` or `--unit UNIT` for a saved mapping with
`--map` and `--link-inputs`. Manifest inputs bind to exact units through optional
`unit` fields. Collection thresholds apply to mapped-definition physical scores;
unmapped/unknown original-section coverage and incomplete whole-image capability
remain explicit. Missing bindings and unconfirmed scopes fail score gates.
`--type-pdb-map CSV` selects per-unit PDB evidence for these collections. Neither
`--link-input` nor `--base-symbol` applies to a collection. See
[linked collections](../manual/comparing-linked-executables.md#compare-mapped-units).

Linked mode can select one mapped symbol with `--symbol ID_OR_NAME` and the
explicit manifest `--link-input ID` (requires a saved project, `--map` and
`--link-inputs`). Optional `--unit` scopes mapping pairing, and `--base-symbol`
selects its rebuilt linkage. `--score strict|code-only`, `--fail-under 0..100`,
`--padding ignore|report|objdiff` and `--show-padding` apply to that selected
comparison. Incomplete or unconfirmed comparisons cannot pass a threshold;
combined raw/symbolic gates require both verdicts. The complete contract is in
[selected linked symbols](../manual/comparing-linked-executables.md#compare-a-mapped-symbol).


Linked reports also include `imports` with schema
`diffzilla.pe-import-evidence`, version 2. It lists normal/delay groups,
raw-name hex/escapes, ordinals, hints, lookup/IAT coordinates and words, plus
ordered bound DLL/forwarder groups with raw timestamps and name offsets.
IAT values and the observed IAT terminator value are nullable. Reserved slots
report geometry and backed lookup identities without fabricated file values;
value-completeness flags are independent of structural capture state.
Independent order flags use true/false/null for same/different/unknown.
Inspection capability does not imply that every component or identity is
known. Import findings do not change score or identity gates.
`--row-limit` limits each side's displayed records independently; full
captured counts and order results remain intact. See the
[import evidence contract](supported-formats.md#pe-imports).

## Report output

Aggregate reports count each eligible original byte once. The score denominator
includes eligible original code and data, rebuilt-only data and conflicting bytes.
Rebuilt-only code has its own count. A rebuilt-only data tail adds its bytes to
the denominator once and earns zero credit. The report weights the original
bytes by their match percentage before adding the tail.

When scopes overlap, the report uses the lowest included score. Bytes receive
exact-match credit only if all included comparisons for that range are exact.
Conflicts and missing or incomplete comparisons earn zero credit. The report
gives separate counts for ignored, library, view-only and optional scopes.
When the denominator is zero, the percentages are null.

The JSON capabilities list includes layout order, masks and captured padding.
Layout alignment, wider objdiff extent inference and archive aggregates are
unavailable.

In a single-symbol report, `data_statistics` splits `compared_bytes` into
`value_bytes`, `relocation_bytes` and `reserved_bytes`, with a count of equal
bytes for each. `target_bytes` and `base_bytes` give the captured original and
rebuilt sizes. Extra bytes on either side count as `target_only_bytes` or
`base_only_bytes`. BSS contributes reserved bytes.

`target_fields` and `base_fields` count comparable fields on each side.
`fields` counts each offset once, divided among `equal_fields`,
`mapping_only_fields`, `missing_target_fields`, `missing_base_fields` and
`different_fields`.

When the compared bytes agree but the size is still unconfirmed, the report can
show `bytes-match`. For other results, it uses the first applicable state in
this order.

1. `incomplete`
2. `extent-unconfirmed`
3. `size-diff`
4. `reloc-diff`
5. `value-diff`
6. `placement-only`
7. `exact`

Only `exact` is fully matched. `row_count` counts all result rows and
`rows_complete` says whether the report includes them all. `complete`
describes the analysis itself.
