# Glossary

The terms used across the diffzilla docs, grouped by area. Each entry gives the name used in the guides first, then other names you may meet on screen, in project files or on the command line. On-screen states and their report values are in [States](#states).

## The project

### Original

The PE32/x86 executable you are reconstructing. diffzilla only reads it. Other names: original executable, original image, image; "target" or the left side in comparison headers and reports.

### Rebuilt

Objects compiled from your source, or the executable linked from that build. A rebuilt object is a COFF or flat OMF object file. Other names: your object, rebuilt object; "base" or the right side in comparison headers and reports.

### Mapping

The project records that say which modules own the original's code and data, where symbols are, and what references point to. Other names: project metadata, project.

### Project revision

The on-disk format number in `project.toml`. diffzilla reads revision 2: a folder of UTF-8 TOML and CSV files. Other names: revision, revision 2 project, native project.

### Draft

The applied, unsaved state of the open project. **Check mapping** reads it and **Save** writes it. Other names: applied draft. In the service, a draft is an editable copy of a saved snapshot with its own generation and history.

### Edit group

One applied change that **Undo** and **Redo** treat as a unit, such as a names list import or **Create module**. Other names: group, undo step.

### Saved change ID

The receipt a save reports when it changes the project. It can undo that saved change in a later session. Other names: receipt, change receipt, change ID.

### Stable ID

The saved ID of a record. It does not change when the record's name changes. Other names: entity ID.

### Mapping digest

The hash of a saved mapping. An export records the digest it read, `inspect` prints it, and an edit request gives it as `base_digest`. Settings are not part of it. Other names: snapshot digest, base digest.

### This machine and Shared

The two settings files. **This machine** is `.local/diff.toml`, only on your computer. **Shared** is `diff.toml`, part of the project. A This machine value overrides a Shared one. See [Project settings](../manual/project-settings.md).

### Objects folder

The folder where your compiler writes objects. The comparison reads them from here. Other names: `rebuilt_root` in `diff.toml`, `--rebuilt-root` on the command line, rebuilt root.

### Source folder

The folder your source files are in. Shared build command paths start there. Other names: `source_root`, source root.

### Names list

A CSV file of addresses and names that labels known addresses. Imported with **File > Import names list…**, which also reads the names in a Watcom executable. Other names: CSV names list.

### Export package

The folder an export writes: i386 COFF objects with symbols and relocations, plus records of what was exported or blocked. Other names: package.

### Export ID

The hash over every file of an export package.

## The mapper

### Mapper

The desktop app's main window, where you map the code and data of the original. Other names: editor.

### Desktop app

The Qt program `diffzilla-gui`. It contains the mapper and the comparison workspace. Other names: Qt editor, desktop editor.

### Module

A group of allocations in the original that the mapping exports as one object. Its origin is `object`, `library`, `import-library`, `resources` or `linker`. Other names: output module.

### Allocation

A range of original code or data given to one module, with a storage kind. Each allocation becomes one COFF section on export. Other names: contribution (project files, edit requests), extent.

### Logical section

An address range in the image that contains allocations. It does not give them to a module. Other names: section.

### Symbol

A function or data identity with a linkage name. It can refer to a place in the original.

### Relocation

A field in code or data that refers to a target. The mapping saves it with a place, a target and an offset from the target, the addend. Other names: reference.

### Binding

The saved target of a relocation: a symbol or allocation anchor plus a signed addend. Other names: saved binding, target.

### Observation

The operand or stored value that the original's bytes contain at a reference field. Other names: observed address, observed operand.

### Possible pointer

Four bytes in data that look like an address but are not saved as a relocation until you choose **Make relocation**. Other names: candidate.

### Struck out relocation

A relocation marked as not an address. It is saved but not exported. Other names: rejected reference.

### VA

Virtual address: an address that includes the image base recorded in the project. Definition dialogs and names lists use VAs.

### RVA

Relative virtual address: an offset from the image base. Saved mapping files use RVAs.

### File offset

The position of a byte in the executable file. It can differ from the RVA.

### Code preview

Unassigned bytes shown as instructions with **Decode as code**. Nothing is saved.

### Not reached

Instructions inside a Code allocation that no analysed path leads to.

### Not analysed

Bytes the analysis did not get to before its budget ran out.

### COMDAT

A COFF section that the linker may merge with other copies of the same name. diffzilla exports a COMDAT allocation with selection ANY.

### COMMON symbol

An uninitialized global that an object defines with a name and a size, and no section. The linker allocates it. A range that came from such symbols is a COMMON allocation in the mapping. See [COMMON allocations](mapping-records.md#common-allocations).

### Generated role

A recorded relationship between a compiler-generated symbol (a string literal, static local, exception data or initializer) and its owner. Other names: generated symbol role.

### Fold

A reviewed relationship between declarations that share one physical code body in the original. Other names: folded function, reviewed fold.

### Compiler copy

One emitted occurrence of a folded function in a comparison object. Reports call the pairing `fold-emission`. Other names: emission, fold emission, emitted occurrence.

## Comparing objects

### Comparison workspace

The window with the **Project**, **Object**, **Symbol** and **Linked exe** pages. See [Comparing objects and symbols](../manual/compare-objects.md).

### Applied mapping

The comparison source that reads the draft as last applied. It is the default. Other names: applied draft, live source.

### Saved mapping

The comparison source that reads the last saved revision, read-only. Other names: saved snapshot.

### Comparison unit

The object a module's symbols are compared with. A module can have several. Chosen with the **Object** field in **Options…**. Other names: unit, object.

### objdiff

An open-source object differ for decompilation projects. diffzilla's code score and its three progress figures follow objdiff's fuzzy match and progress report, with percentages that diffzilla calculates itself.

### Strict score

**Match**: the score over everything the enabled criteria cover. Report value: `strict_percent`.

### Code-only score

**Match, excusing mapping**: the strict score, also excusing differences that a mapping reference could explain. Report value: `code_only_percent`.

### Progress figures

**Code fuzzy**, the size-weighted match of program code; **Code exact**, the share of code in exact functions; and **Functions exact**, the number of exact functions. Report values: `measured.match_percent`, `measured.exact_code_percent`, `measured.functions_exact`. See [Tracking progress](../manual/compare-progress.md).

### Exact

A function at 100% with nothing left to check. Report value: `matched`. Other names: confirmed.

### May change

A score that can still change, because a size is unconfirmed or the comparison stopped short. Shown as a **may change** chip.

### Stale

Scores on screen that were measured before the latest mapping change or build, or by another build of diffzilla. Shown as a **stale** chip, or **project stale** when only the open object is refreshed automatically. Compare again to update them. Other names: out of date.

### Numbered name

A name the compiler numbers, such as `$T43391`, `$SG77`, `$L51` or the static guard `?$S12@?1??f@@YAXXZ@4EA`. Every build renumbers them, so diffzilla pairs them by what refers to them. Other names: compiler-numbered name.

### Layout finding

A mapping problem found from the layout of the original: an overlap, or a gap too big for the alignment. Report value: `layout_finding`.

### Size settled by layout

A size confirmed by what follows the symbol in the original, or by the original's code in a project with a Watcom compiler. Report value: `extent_settled_by_layout`.

### Mask

A saved decision that leaves bytes out of the effective score, with a reason. Other names: mask decision.

## Special inputs

These terms appear in the [comparison evidence reference](comparison-evidence.md) and the [model pages](../model/README.md).

### Compiler preimage

The bytes the compiler wrote before a recorded post-link patch. Comparisons use them when the mapping records `post-link-patches = 1`. Other names: preimage.

### Compiler-basis seal

A record that ties a proof to the compiler-byte view it was checked against. A proof needs a new one even when the compiler bytes equal the original's. Other names: compiler-basis dependency seal.

### Storage proof versions

The versions of reviewed function-owned storage proofs: legacy-v1, strict-v2 and comparison-v1. Other names: storage contract.

### Native predicate

The full native check of a storage proof, run again on the selected byte view. Other names: native checks.

### Weak record versions

The supported weak reference records: weak-external-v1, weak-reference-v1 and weak-reference-v2.

### Class-105 primary

The COFF weak external symbol (storage class 105). Its auxiliary record gives the fallback and the search mode. Other names: weak primary.

### Profile-9 package

An export package profile that contains reviewed weak declarations, fallback and search contracts, and projected references.

## Linked executables

### Linked exe

The executable your project's real build links, compared with the original. Other names: rebuilt executable, `--rebuilt-exe`, `image_path` in `[linked]`.

### Linked exe page

The comparison workspace page that compares the linked exe with the original (**View > Compare linked exe**, Ctrl+3). Other names: linked comparison, linked mode (`diff --mode linked`). See [Comparing linked executables](../manual/linked-compare.md).

### Linker map

The MAP file the linker writes, which tells diffzilla where each symbol landed. Other names: MAP, **Linker map (optional)**, `--map`, `map_path`.

### Variant link

A second link of the same objects and options with `/MAP` added, used to get a map when the real build writes none. Other names: `--variant-exe`.

### Objects list

A JSON file that ties each object in the map to an object file or library member, and optionally to a comparison object. Other names: link inputs manifest, input manifest, **Objects list (JSON)**, `--link-inputs`, `inputs_path`, schema `diffzilla.link-inputs`.

### Resources list

A JSON file that lists the RES files passed to the linker. Other names: resource inputs manifest, **Resources list (JSON, optional)**, `--resource-inputs`, `resource_inputs_path`, schema `diffzilla.resource-inputs`.

### Byte-identical

The raw file result matches every byte. Only the raw file result decides this; masks do not.

### Raw file result

The comparison of every byte of the two files by file offset. Report value: `raw-file`.

### Raw same-RVA image result

The comparison of the bytes at each loaded address. Report value: `raw-image`. Shown as **Same-address** on the **To do** tab.

### Masked file result

The raw file result without the bytes that enabled masks and PE rules leave out. Report value: `masked-file`. Shown as **Masked**.

### Symbolic mapped definitions

The result that scores mapped symbols against their bytes in the linked exe. Other names: mapped result, symbol scores.

### PE rule

A mask that leaves out one kind of PE metadata, such as the COFF timestamp, from the masked file result. Other names: PE rule mask, `[masks.rules]`, `--mask-rules`.

### Unexplained bytes

Differing bytes that no **To do** rule could classify. Report value: `unexplained`.

### Field-placed section

A section the map does not list, placed from the relocated fields that refer to it. Report value: `field-placed-section`.

### Selected COMDAT copy

The copy of a COMDAT that the linker used. A field takes its address when the field's own object's copy was discarded. Report value: `selected-comdat-copy`.

### Weak default

The default symbol of a weak external. A linked field that points to a weak external takes its default's address when the map does not list the weak name. Report value: `weak-default`.

### Paired-start order

Whether the start order of two known symbol pairs differs between the original and the linked exe. Other names: relative start order, inversion.

### Capability

How much of the linked comparison is possible: `raw-only` without a map, `incomplete` with one.

### What was read

The list in the **Linked inputs** window of each input file and its state after a refresh.

## Building

### Build panel

The dock in the comparison workspace that runs your build command for the open object and shows its output. See [Building from the comparison workspace](../manual/build-from-workspace.md).

### Build commands

The window, opened by **Set up…**, where the build commands, **Run in**, where they are saved, the environment, the timeout and approvals are set.

### Build one object

The command that builds the object open on the **Object** or **Symbol** page. Other names: object command, `[build] object_command`.

### Build everything

The command that builds the whole project. Other names: `[build] command`, Build all.

### This object only

A command for one object, used in place of **Build one object** when that object is built. Other names: per-object override, `[units."<id>"] build_command`.

### Approval

Your consent, saved on this machine, for one command text with its **Run in** text in one project folder. It covers every object; a change to the text asks again. Other names: approved command.

### Placeholder

A name in braces, such as `{object_id}` or `{source}`, that a build command fills in for the object at each build.

### Compilation database

A `compile_commands.json` file. Other names: compile database, compile commands.

### Compile record

One entry of a compilation database: a source file and the command that compiles it.

### Response file

A file of compiler options passed as `@file`. MSDEV writes temporary ones and deletes them after each compile.

### Recording stand-in

`diffzilla-record.exe`, placed on `PATH` as `cl.exe`, `link.exe`, `lib.exe` or `ml.exe` by `record-build`. It logs each call and its response files, then runs the real tool.

### Toolchain profile

`msvc5` or `msvc6`: a compiler family whose environment diffzilla can work out from its install folder.

### Install root

The VC6 `Microsoft Visual Studio` folder or the VC5 `DEVSTUDIO` folder that a toolchain profile reads.

### Setup script

A vendor batch file, such as `VCVARS32.BAT`, that sets a compiler's environment.

### Source-change trigger

**Build when a source file changes**: runs the approved command when a watched source or header changes.

## Command line and automation

### Edit request

A TOML file of grouped edit operations that `edit` previews and commits. Other names: request file, grouped edit.

### Native service

`diffzilla-service`, the process without Qt that answers JSON-RPC requests on stdin and stdout. Other names: service, backend.

### MCP adapter

The Python `diffzilla_mcp` package that offers the native service to MCP clients as tools. Other names: adapter, MCP server.

### Host

One running `diffzilla_mcp serve` process that all MCP clients share. Other names: MCP host.

### Bridge

`diffzilla_mcp bridge`, which connects an MCP client that only speaks stdio to a running host.

### Allowed folder

A folder given to the host with `--project-root`, `--image-root`, `--output-root`, `--import-root` or `--object-root`. Requests outside these folders are refused. Other names: root.

### Generation

A draft's change counter. Each change request must give it.

### Pinned snapshot

A saved state opened for reading. It does not change while drafts change. Other names: snapshot, view.

### Job

A check, scan or export that the service runs in the background from a pinned snapshot.

### Operation ID

The ID a client chooses for a commit request, used to find its result after a lost reply. Field: `operation_id`.

## States

How on-screen state labels appear in reports. Guides use the screen label.

| On screen | Report value |
|---|---|
| **exact** | `exact` (one symbol), `matched` (aggregate reports) |
| **size unconfirmed** | `extent-unconfirmed`, `unconfirmed` |
| **comparison unfinished** | `incomplete`, `unresolved` |
| **section differs** | `placement-only` |
| **no pair** | `unpaired`, `base-only` |
| **linked only** (Linked exe page) | `base-only` |
| **not in your object**, **not in the linked exe** | `target-only` |
| **discarded COMDAT copy**, **discarded copy** (Symbol page score) | `discarded-duplicate` |
| **not in the original** | `not-in-original` |
| **bytes match (size unknown)** | `bytes-match` |
| **in several objects** | `several-objects` |
| **matches with masks** | `masked-match` |
| **unreadable** | `rejected` |
| **size differs** | `size-diff` |
| **value differs** | `value-diff` |
| **relocation differs** | `reloc-diff` |
| **no input** (Linked exe page, **Code / data** list) | None. The page shows it for a definition whose object has no input in the objects list. Reports do not list such a definition as a compared symbol. |
| **not checked: nothing refers to it** | `numbered` |

The **may change** reasons **trailing padding** and **only numbered names differ** also have no report value: the Symbol page works them out from the rows it shows ([May change chips](comparison-scores.md#may-change-chips)).

The **Coverage** strip's legend uses **exact**, **size unconfirmed**, **masked**, **not compared**, **not in any module**, **comparison unfinished** and **differs**.

[Documentation index](../index.md)
