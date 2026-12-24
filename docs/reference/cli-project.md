# Project commands reference

This page lists the commands that create, check, edit and repair a project. Argument rules and exit statuses shared by all commands are in the [CLI reference](cli.md). For scripted workflows, see [Using the command line](../manual/script-command-line.md).

## new

```text
diffzilla new NEW_DIRECTORY --image EXE [--name NAME]
```

Creates a project from an executable. The file format of the result is in [created and seeded projects](project-format.md#created-and-seeded-projects).

| Option | Meaning | Default |
|---|---|---|
| `NEW_DIRECTORY` | The project directory. It must not exist, and its parent must exist. | |
| `--image EXE` | The executable to parse. | |
| `--name NAME` | The project's display name. | The executable's file stem |

The project contains the image identity and one logical section per placed PE section. It owns no module, allocation or symbol. The command prints the project name and ID, the image SHA-256, the number of logical sections and the entry point.

## seed

```text
diffzilla seed PROJECT --image EXE [--preview]
```

Adds the import address table as a logical section and one external symbol per imported function, as one undoable group with a change receipt. The records it writes are in [created and seeded projects](project-format.md#created-and-seeded-projects).

- **`--preview`** prints the same file and entity plan as `edit --preview` and writes nothing.
- **Refusals.** An executable that does not match the project, an executable without imports, and a table that an existing symbol or allocation already claims. Running `seed` twice is therefore an error, not a duplicate.

## inspect

```text
diffzilla inspect PROJECT [--module NAME_OR_ID] [--reloc ID]
```

Prints a summary and writes nothing.

| Form | Prints |
|---|---|
| No options | The project name and ID, the mapping digest, the image SHA-256, the counts of modules, contributions, symbols and relocations, and the error diagnostics with the error and warning counts. |
| `--module` | Also every contribution of the module (RVA, size, BSS or initialized), its symbols, its relocations with their targets and addends, and all its diagnostics. |
| `--reloc ID` | One relocation: its RVA, contribution, binding and addend, state, observed target or fixed value, current target, and the diagnostics about the relocation, its contribution and its target. With `--module`, the relocation must belong to that module. |

Inspection never turns unresolved diagnostics into exit status 3.

Use `--symbol ID` or `--claim ID` to read one subject with both grade axes, assertions, bases and citations. Use `--grade inferred|attested` with optional `--axis identity|extent` to filter on stored grades. Supply `--image EXE` for PE witness hints. Module inspection includes claims for both assigned owners and candidate owners.

## coverage

```text
diffzilla coverage PROJECT --image EXE [--section NAME] [--json] [--ranges NEW_FILE]
```

Reports how much of each PE section the mapping and original executable explain. Each byte up to the section's virtual size counts once, including uninitialised bytes. The command takes the standard project read lock to load the saved mapping and verifies the original PE's identity.

| Option | Effect |
|---|---|
| `--image EXE` | Reads the executable recorded in the project. |
| `--section NAME` | Selects a PE section by its case-sensitive name. The default is all loaded sections. |
| `--json` | Prints the `diffzilla.native-coverage` JSON report, version 2. The default is text. |
| `--ranges NEW_FILE` | Writes a `diffzilla.native-coverage-ranges` JSON file with each unmapped range, its covering contribution when present and its nearest symbols on either side. RVAs use an inclusive start and exclusive end. The destination must be new. |

The report counts saved symbol extents, including each symbol's [lead](mapping-records.md#symbol-lead), and reachable instructions for mapped functions without a saved size. For such a function with a lead, it counts both. It also counts import and resource records and reviewed switch storage. Where records overlap, switch storage takes precedence, followed by resources, imports and symbols. A contribution supplies ownership context for gaps.

The command tests each whole gap for fill, including section edges. Code alignment can mix `90`, `8B FF`, `8B C0`, `8D 49 00`, `8D 64 24 00`, `8D 9B 00 00 00 00` and `8D A4 24 00 00 00 00`. In a project with a Watcom compiler, its [fill instructions](comparison-scores.md#padding-after-a-symbol), with the zeros that the linker adds after them, are code alignment too. Trap fill is a run of `CC`. Code alignment and trap fill count only in code sections. Zero fill is a run of `00` in file-backed, initialised space. The gap must be shorter than the largest power-of-two alignment of its end, at the next covered range or at the section end. A gap containing table data is unmapped unless records explain it. The report shows fill between owners of the same module as **inside contribution** and fill between different modules as **between modules**.

The `unidentified-initialized` and `unidentified-zero-bss` classes count as explained bytes. Each class has identity and extent counts for `attested`, `inferred` and `ungraded`. Disagreement between symbol views or a stale assertion counts as ungraded. The report lists witness hints by axis and subject ID. `--ranges` lists the residual unmapped ranges in version 1.

## check

```text
diffzilla check PROJECT [--module NAME_OR_ID] [--image EXE] [--full]
```

Validates the project and prints its diagnostics. It returns 3 when the loaded project has semantic errors and 0 when it has only warnings or none.

| Option | Effect |
|---|---|
| None | Validates metadata only, and says that executable backing was not checked. |
| `--image EXE` | Also checks the image SHA-256, the image layout and the initialized file spans, and the storage records that changed. |
| `--full` | With `--image`, checks every storage record, not only the changed ones. |
| `--module NAME_OR_ID` | Checks that module's dependency closure. It includes the allocation of every anchor that the module refers to, even when the anchor belongs to another module. It does not require exporting unrelated modules. |

- **Global checks** report every unresolved diagnostic.
- **Unknown recovered alignment** is a warning. The comparison export profile uses alignment 1 for it.
- What `check` validates is in [validation](project-format.md#validation). How far an image check replays storage proofs is in [what adoption replays](storage-proofs.md#what-adoption-replays).

## edit

```text
diffzilla edit PROJECT --changes REQUEST.toml [--image EXE] [--preview]
```

Applies an edit request as one atomic group. The [edit request reference](edit-requests.md) defines the request fields and operations: splitting, merging and resizing allocations, splitting a logical section, removing a record with the diagnostics and evidence pointers that refer to it, and deciding discovered references, with the overlap check they share.

- **`--preview`** prints the file and entity plan and writes nothing.
- **`--image EXE`** is required for guarded `fold-verify` operations in the request.

## undo

```text
diffzilla undo PROJECT --change CHANGE_ID
```

Reverses a saved change from its durable receipt and saves the reversal as a new change. It prints the new change ID and the mapping digest. Receipt reversal restores the exact before and after file bytes ([ordinary CSV edits](project-format.md#ordinary-csv-edits)).

## rebind

```text
diffzilla rebind PROJECT --reloc ID --to SYMBOL_OR_CONTRIBUTION_ID [--image EXE]
```

Binds one relocation to another target and saves it.

- **Target.** A symbol ID, or a contribution ID. A contribution is stored as `anchor:CONTRIBUTION_ID`, and export writes an anchor symbol when one is needed.
- **Addend.** The intended destination does not change; the command computes the new signed byte addend, with the same core operation that the synthetic writer tests use. One-past and negative addends are valid. The intended destination can differ on purpose from the target observed in the input image.
- **Unknown anchors.** An anchor whose address is unknown must be resolved before rebinding.
- **Original.** Give `--image` when the relocation is in a section with a claim. The command says so if it needs the original.
- **Save.** The command updates one CSV row through the journaled writer, checks for stale project changes and returns a durable change receipt. It does not change provenance or the input observation.
- **Budget.** An edit that exceeds its file budget fails instead of rewriting several files.
- **Output.** The relocation ID, the new target, the addend and the change ID.

## set-compiler

```text
diffzilla set-compiler PROJECT --compiler msvc5|msvc6|watcom10.5|watcom10.6 [--preview]
```

Sets the compiler that built the original, `[toolchain] compiler` in `project.toml`, and saves it as one change. For a Watcom compiler it also adds the [toolchain version](project-format.md#toolchain-version), which makes older builds refuse the project, and removes it for the others.

The compiler decides how names, jump tables and fill are read, so set it before you import names or create modules. It does not change the [environment of a build](build-commands.md#toolchain-profiles).

| Refused | Why |
|---|---|
| Any other compiler | There are no rules for it. It can still be written by hand, if it is not a Watcom one. |
| `msvc5` or `msvc6`, while a function has a [symbol lead](mapping-records.md#symbol-lead) | Only Watcom's compilers put jump tables in front of functions. |
| A Watcom compiler, while the project has [generated roles](mapping-records.md#generated-symbol-roles) | They are for the names of Microsoft's compilers. |
| Any compiler, while the project has [undecided relocations](#convert-relocations) | Convert them first, as for other commands that write. |

Another compiler makes the recorded policies of [replicated definitions](mapping-records.md#replicated-definition-storage-feature) out of date, because the compiler is one of the facts that their review used. The command prints how many. Adopt them again with [`replicated --all --readopt`](cli-mapping.md#re-adopting-stale-policies).

`--preview` prints the plan and writes nothing. Setting the compiler that the project has already saves nothing.

## convert-relocations

```text
diffzilla convert-relocations PROJECT [--image EXE] [--preview]
```

Converts undecided relocations saved by an older version, which every command that writes refuses to work with ([arguments](cli.md#arguments)).

| Record | Becomes |
|---|---|
| Scanner proposal in code | A relocation |
| Scanner proposal in data, or without an owner | Removed |
| Hand-added undecided record | A relocation |
| Previously flagged relocation with a missing target | A relocation |
| Existing relocation without a target | Unchanged |

The command prints these counts, then saves the conversion as one change. `--preview` prints the counts and the plan and writes nothing. Give `--image` when a relocation is in a section with a claim.

## recover

```text
diffzilla recover PROJECT
```

Runs journal recovery for an interrupted save and validates the resulting project. The recovery protocol is in [transactions](../development/transactions.md).

## repack

```text
diffzilla repack PROJECT --out NEW_DIRECTORY
```

Writes a copy of the project with its CSV tables in the default partitions ([partitions](project-format.md#partitions)).

- **New directory.** The parent of `NEW_DIRECTORY` must exist. The source project is not rewritten.
- **Unchanged.** IDs, values, evidence, mappings, and module and type file placement.
- **Ordinary saves and rebinds** do not repack. They split a partition only when it exceeds the 4,096-row or 512 KiB limit.

[CLI reference](cli.md) · [Mapping commands](cli-mapping.md) · [Documentation index](../index.md)
