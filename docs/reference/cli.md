# CLI reference

This page gives the syntax of every `diffzilla` command, the rules shared by all arguments and the exit status. Each command's options are on the page for its group, listed under [Commands](#commands). For scripted workflows, see [Using the command line](../manual/script-command-line.md).

The CLI reads revision 2 projects only. Their `project.toml` declares `format = "diffzilla-project"` and `revision = 2` ([project format](project-format.md)). To build the CLI, see [building](../development/building.md).

## Synopsis

```text
diffzilla                         # print help
diffzilla --help
diffzilla --version
diffzilla new NEW_DIRECTORY --image EXE [--name NAME]
diffzilla toolchain-env INSTALL_ROOT --profile msvc5|msvc6|watcom10.5|watcom10.6 [--format text|json]
diffzilla toolchain-env SCRIPT --capture [--arguments TEXT] [--format text|json]
diffzilla type-build COMPILE_COMMANDS --profile msvc5|msvc6 --out DIR (--file SOURCE | --record INDEX)
                 [--compiler EXE] [--project-root DIR] [--headers LIST] [--coordination DIR] [--timeout SECONDS] [--approve FINGERPRINT]
diffzilla msdev-import PROJECT.dsp|EXPORTED.mak [--configuration NAME] [--compile-commands NEW_FILE] [--format text|json]
diffzilla record-build PROGRAM --real-tools DIR --log NEW_FILE [--arguments TEXT] [--directory DIR]
diffzilla record-log LOG [--compile-commands NEW_FILE] [--batch NEW_FILE.cmd] [--makefile NEW_FILE.mak] [--cmake NEW_DIR] [--format text|json]
diffzilla diff-deltas PREVIOUS_REPORT CURRENT_REPORT [--format text|json] [--row-limit 0..100000] [--fail-on-regression]
diffzilla inspect PROJECT [--module NAME_OR_ID] [--reloc ID]
diffzilla coverage PROJECT --image EXE [--section NAME] [--json] [--ranges NEW_FILE]
diffzilla seed PROJECT --image EXE [--preview]
diffzilla import-names PROJECT --image EXE --library LIB [--preview]
diffzilla link-aliases PROJECT --image EXE --library LIB (--rebuilt-root DIRECTORY | --all) [--preview]
diffzilla reference-aliases PROJECT --image EXE [--rebuilt-root DIRECTORY] [--module NAME_OR_ID] [--replace] [--preview] [--json]
diffzilla record-sizes PROJECT --image EXE [--module NAME_OR_ID] [--preview]
diffzilla align PROJECT --image EXE [--module NAME_OR_ID] [--rebuilt-root DIRECTORY] (--preview | --contribution ID[,ID...])
diffzilla literal-names PROJECT --image EXE [--module NAME_OR_ID] [--preview]
diffzilla missing-references PROJECT --image EXE --symbol ID [--rebuilt-object OBJ | --rebuilt-root DIRECTORY] [--preview]
diffzilla generated-roles PROJECT [--export-naming] [--module NAME_OR_ID] [--image EXE --rebuilt-root DIRECTORY] (--preview | --symbol ID[,ID...])
diffzilla link-inputs PROJECT --map MAP [--rebuilt-root DIRECTORY] [--library-root DIRECTORY]... [--out NEW_JSON]
diffzilla replicated PROJECT [--image EXE] [--group ID_OR_LINKAGE [--adopt ACKNOWLEDGEMENTS | --withdraw] [--preview]]
diffzilla replicated PROJECT --image EXE --refresh [--group ID_OR_LINKAGE] [--preview]
diffzilla replicated PROJECT --image EXE --all [--readopt] [--preview]
diffzilla discover-function PROJECT --image EXE --rva ADDRESS
diffzilla sweep PROJECT --image EXE --rva ADDRESS [--to-boundary]
diffzilla symbol-leads PROJECT --image EXE (--preview [--objects DIR] | --apply --plan FILE)
diffzilla switch-storage PROJECT --image EXE --owner ID --file JSON (--preview | --apply --evidence ID --source ID --record N)
  [--format text|json | --json]
diffzilla scan PROJECT --image EXE (--module NAME_OR_ID | --contribution ID | --rva START --end END | --all) [--preview]
diffzilla edit PROJECT --changes REQUEST.toml [--image EXE] [--preview]
diffzilla undo PROJECT --change CHANGE_ID
diffzilla convert-relocations PROJECT [--image EXE] [--preview]
diffzilla set-compiler PROJECT --compiler msvc5|msvc6|watcom10.5|watcom10.6 [--preview]
diffzilla recover PROJECT
diffzilla repack PROJECT --out NEW_DIRECTORY
diffzilla check PROJECT [--module NAME_OR_ID] [--image EXE] [--full]
diffzilla rebind PROJECT --reloc ID --to SYMBOL_OR_CONTRIBUTION_ID [--image EXE]
diffzilla export PROJECT --image EXE --out NEW_DIRECTORY --module NAME_OR_ID [--rebuilt-object OBJ]
diffzilla export PROJECT --image EXE --out NEW_DIRECTORY --all [--rebuilt-root DIRECTORY]
                 [--mode physical|unfolded] [--comparison-unit ID[,ID...]] [--emission ID[,ID...]]
diffzilla export-resources PROJECT --image EXE --out NEW_FILE [--report NEW_FILE]
diffzilla folds PROJECT --family fold-group|fold-member|comparison-unit|fold-emission|fold-choice
                [--id ID] [--group ID] [--member ID] [--unit ID] [--reference ID] [--search TEXT]
                [--status STATUS] [--offset N] [--limit 1..256]
diffzilla fold-verify PROJECT --group ID --image EXE [--expected-digest DIGEST [--preview]] [--offset N] [--limit 1..256]
diffzilla diff - --target package:DIR --all|--unit ID --rebuilt-root DIR [--image EXE] [--mask-file MASKS_CSV] [--own-file OWN_CSV] [--report NEW_FILE]
diffzilla diff - --target package:DIR --unit ID --rebuilt-object OBJ --symbol ID_OR_LINKAGE [--image EXE]
               [--type-pdb PDB] [--data-scope auto|record|allocation]
diffzilla diff PROJECT --image EXE --all|--unit ID [--rebuilt-root DIR] [--library-root DIR]... [--cache DIR] [--format text|json] [--fail-under 0..100]
diffzilla diff PROJECT|- --mode linked --image ORIGINAL --rebuilt-exe EXE [--map MAP [--variant-exe VARIANT_EXE] [--link-inputs MANIFEST_JSON]] [--mask-file MASKS_CSV] [--resource-inputs JSON] [--masks on|off]
               [--require raw-file|raw-image|masked-file] [--mask-rules NAME,...|none] [--confirm-large-rules NAME,...|none]
               [--format text|json|todo] [--row-limit 0..8192] [--report NEW_FILE]
               [--all | --unit OBJECT_ID | --symbol SYMBOL --link-input ID [--unit OBJECT_ID] [--base-symbol LINKAGE]]
               [--score strict|code-only] [--fail-under 0..100] [--padding ignore|report|objdiff] [--show-padding]
diffzilla diff PROJECT --image EXE --mode image (--rebuilt-root DIR | --rebuilt-object OBJ_OR_LIB) [--locate] [--name-proposals NEW_FILE]
               [--masks on|off] [--cache DIR] [--format text|json] [--report NEW_FILE]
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

`diff` takes more options than these lines show, such as masks, padding and type PDBs. The [diff command reference](diff-command.md#options) lists all of them, and the [linked comparison reference](linked-comparison.md#command-line-options) the linked-mode options.

## Reading the synopsis

| Notation | Meaning |
|---|---|
| `[...]` | Optional. |
| `(A \| B)` | Give one of the choices. |
| `A\|B` in a value | One of the listed values. |
| `UPPER_CASE` | A value you supply. |
| `...` after an option | The option can repeat. Only `--library-root` repeats. |

Do not type the brackets, parentheses or placeholders.

## Arguments

| Argument | Rule |
|---|---|
| `PROJECT` | A directory that contains `project.toml`. |
| Module arguments (`--module`) | A stable module ID, or a module name that only one module has. |
| Other entity arguments | Stable IDs, not names. Commands that accept a linkage name say so. |
| `--image`, `--rebuilt-object` and other file arguments | Local file paths. They are not saved in the project. `--rebuilt-object` is always optional. |
| `--rva`, `--end` | Hexadecimal RVAs, with or without `0x`, at most eight digits. Not VAs and not decimal. |
| `NEW_FILE`, `NEW_DIRECTORY` | Must not exist. Their parent directory must exist. diffzilla never overwrites an existing project or output directory. |
| Single-use options | Given at most once. A repeated option is an argument error. |

- **Help.** With no arguments, `diffzilla` prints help and returns 0. `--help` and `--version` on their own also return 0.
- **Version.** `diffzilla --version` and `diffzilla-service --version` print the program name and version. A clean release prints the version alone after the name. In `0.4.4-dev.61 (ee650cbb)`, the build is 61 commits past the nearest release tag, before the 0.4.4 tag. In `0.4.4+5 (ee650cbb)`, it is five commits past the 0.4.4 tag. Changes to tracked files add `, modified` after the commit ID, even at a release tag. Without a visible tag, the build shows the version and commit ID. Without Git or a checkout, it shows the version alone.
- **Older relocation records.** While a project has undecided relocations from an older version, every command that writes refuses with the message to run [`convert-relocations`](cli-project.md#convert-relocations). `inspect`, `check`, `coverage`, `diff`, `sweep`, `discover-function`, `folds` and `fold-verify` without `--expected-digest` still run and print the message on stderr. `edit` checks the whole request first.
- **Interrupted saves.** A command that reads a project with an interrupted save pending says so on stderr and reads the project as that save leaves it. The next save finishes it.
- **Project lock.** `inspect`, `check`, `coverage`, `diff`, `folds`, `sweep`, `discover-function`, `link-inputs`, `export` and `export-resources` wait up to five seconds for another process to release the project lock.
- **Unresolved facts.** Commands that only read still work on a project that has unresolved diagnostics.

## Exit status

| Status | Meaning |
|---|---|
| `0` | Success, help or version. `check` found no errors. A whole-project export blocked no unit. A comparison without a threshold finished, even when bytes differ. |
| `1` | Malformed metadata, review or source file. The image does not match. A stale review or save. The operation refused for a semantic reason. An I/O failure. A failed named-module export. A `diff` unit, package or linked report in which an object could not be read or a scope marked exact failed the exact check; the report is still written ([scopes that fail the exact check](diff-reports.md#scopes-that-fail-the-exact-check)). |
| `2` | Unsupported command or option. A repeated or missing argument. A mode and option that cannot go together. Malformed RVA, paging or publication-token syntax. |
| `3` | `check` found semantic errors. A published whole-project package has blocked units. A `diff` threshold, completeness gate or linked identity gate failed. `diff-deltas --fail-on-regression` found a regression. `scan --all` left out some code. |

- **Scope errors.** A scope check can return 1 after the arguments parsed correctly, which is separate from argument parsing. For example, `scan` with no scope or two scopes returns 1, while a missing or malformed range endpoint returns 2.
- **Warnings** alone never fail `check` or `export`.
- **Inspection** never turns unresolved diagnostics into status 3.
- Each command's page lists the statuses it adds.

## Commands

| Command | Does | Page |
|---|---|---|
| `new` | Creates a project from an executable. | [Project commands](cli-project.md#new) |
| `seed` | Adds the import address table and one symbol per import. | [Project commands](cli-project.md#seed) |
| `inspect` | Prints a project, module or relocation summary. | [Project commands](cli-project.md#inspect) |
| `coverage` | Reports byte coverage in the original executable. | [Project commands](cli-project.md#coverage) |
| `check` | Validates metadata, and backing with `--image`. | [Project commands](cli-project.md#check) |
| `edit` | Applies an edit request. | [Project commands](cli-project.md#edit) |
| `undo` | Reverses a saved change. | [Project commands](cli-project.md#undo) |
| `rebind` | Binds one relocation to another target. | [Project commands](cli-project.md#rebind) |
| `convert-relocations` | Converts undecided relocations from an older version. | [Project commands](cli-project.md#convert-relocations) |
| `set-compiler` | Sets the compiler that built the original. | [Project commands](cli-project.md#set-compiler) |
| `recover` | Runs journal recovery for an interrupted save. | [Project commands](cli-project.md#recover) |
| `repack` | Writes a copy with the default file partitions. | [Project commands](cli-project.md#repack) |
| `import-names` | Renames import symbols from an import library. | [Mapping commands](cli-mapping.md#import-names) |
| `link-aliases` | Records the weak aliases a library such as `OLDNAMES.LIB` declares, and the second names in an OMF library. | [Mapping commands](cli-mapping.md#link-aliases) |
| `reference-aliases` | Records which library alias each relocation used, from your objects. | [Mapping commands](cli-mapping.md#reference-aliases) |
| `names-list` | Adds names from a CSV list of addresses. | [Mapping commands](cli-mapping.md#names-list) |
| `record-sizes` | Sizes MSVC RTTI records. | [Mapping commands](cli-mapping.md#record-sizes) |
| `align` | Proposes contribution alignments. | [Mapping commands](cli-mapping.md#align) |
| `literal-names` | Corrects `__real@` literal names from their bytes. | [Mapping commands](cli-mapping.md#literal-names) |
| `missing-references` | Adds one symbol's references that the original's bytes show and your object agrees on. | [Mapping commands](cli-mapping.md#missing-references) |
| `generated-roles` | Proposes generated symbol roles and their export names. | [Mapping commands](cli-mapping.md#generated-roles) |
| `sweep` | Decodes forward from an address and proposes an extent. | [Mapping commands](cli-mapping.md#sweep) |
| `discover-function` | Reports a function's reachable code and storage. | [Mapping commands](cli-mapping.md#discover-function) |
| `symbol-leads` | Reviews and records vftable locator slots, and the jump tables in front of Watcom functions, as symbol leads. | [Mapping commands](cli-mapping.md#symbol-leads) |
| `switch-storage` | Reviews and records function-owned switch storage. | [Mapping commands](cli-mapping.md#switch-storage) |
| `scan` | Proposes references for a module, allocation or range. | [Mapping commands](cli-mapping.md#scan) |
| `replicated` | Reviews and records replicated-definition policies. | [Mapping commands](cli-mapping.md#replicated) |
| `create-module` | Creates modules from rebuilt objects. | [Mapping commands](cli-mapping.md#create-module) |
| `move-symbol-owner` | Moves a symbol to the module of the object that defines it. | [Mapping commands](cli-mapping.md#move-symbol-owner) |
| `mark-not-in-original`, `unmark-not-in-original` | Marks a rebuilt symbol that the original does not have. | [Mapping commands](cli-mapping.md#mark-not-in-original-and-unmark-not-in-original) |
| `export` | Writes an export package. | [Export commands](cli-export.md#export) |
| `export-resources` | Writes the original's resources as a RES file. | [Export commands](cli-export.md#export-resources) |
| `folds` | Lists reviewed fold records. | [Export commands](cli-export.md#folds) |
| `fold-verify` | Previews or adopts a fold group proof. | [Export commands](cli-export.md#fold-verify) |
| `link-inputs` | Drafts an objects list from a MAP file. | [Export commands](cli-export.md#link-inputs) |
| `toolchain-env` | Derives or reads a compiler environment. | [Build commands](cli-build.md#toolchain-env) |
| `msdev-import` | Reads compile records from a Developer Studio project. | [Build commands](cli-build.md#msdev-import) |
| `record-build` | Runs a build and records each tool call. | [Build commands](cli-build.md#record-build) |
| `record-log` | Reads a recorded build and writes compile records or replay scripts. | [Build commands](cli-build.md#record-log) |
| `diff` | Compares the original with rebuilt objects or executables. | [Diff command](diff-command.md) |
| `diff-deltas` | Compares two saved diff reports. | [Diff command](diff-command.md#diff-deltas) |
| `type-build` | Compiles a unit again with full CodeView types. | [Diff type inputs](diff-types.md#type-builds) |

## Where outputs belong

Export packages, comparison reports, requests and caches belong in ignored directories, such as `.local` or `out` in the project ([local state](project-format.md#snapshot-digest-and-local-state)). They are not mapping data and do not replace the report service's history.

## Related pages

- **Request fields:** the [edit request reference](edit-requests.md).
- **Undo, local history, locking and recovery:** [transactions](../development/transactions.md). Loading reads metadata under an OS-owned lock and recovers any pending transaction first.
- **Snapshots and drafts:** the [architecture guide](../development/architecture.md) describes immutable loaded snapshots, editable drafts, the shared planning result and the narrower C++ persistence API. These API boundaries do not change native files or CLI syntax.

[Using the command line](../manual/script-command-line.md) · [Documentation index](../index.md) · [README](../../README.md)
