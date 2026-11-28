# Working from the command line

The CLI reads the same native projects as the [editor](editor.md). It can inspect and check metadata, preview grouped edits, commit them with receipts, and export saved objects without Qt or an MCP host. It reads the original executable as data; it never runs it.

The supported application build is Windows x64. Input images are PE32/x86 and output objects are i386 COFF. See [Building](../development/building.md) if you need an executable, and [CLI reference](../reference/cli.md) for the complete command syntax.

Examples assume `diffzilla` is on PATH. Replace quoted placeholders with your paths or exact saved identities: `PROJECT` is a directory containing `project.toml`, `MODULE` is a unique module name or stable ID, and `ORIGINAL_EXE` is its original image. Each `bash` block contains one command and is also usable in PowerShell. Run repository scripts from the repository root; Git Bash accepts the forward-slash paths shown here.

## Create or inspect a project

To start from an executable, give `new` a destination that does not exist:

```bash
diffzilla new "NEW_PROJECT_DIRECTORY" --image "ORIGINAL_EXE" --name "PROJECT_NAME"
```

This records image identity and logical sections, not recovered ownership. If the image has imports, preview seeding before saving import symbols:

```bash
diffzilla seed "PROJECT" --image "ORIGINAL_EXE" --preview
```

```bash
diffzilla seed "PROJECT" --image "ORIGINAL_EXE"
```

Seed is one receipt-bearing group. A previously claimed table refuses rather than being seeded again.

Inspect an existing mapping before editing:

```bash
diffzilla inspect "PROJECT"
```

Inspection reports the mapping snapshot digest and remains available with unresolved knowledge. Narrow it with `--module MODULE` or `--reloc REFERENCE_ID` when you need one record's facts. Names can change; prefer stable IDs for edits.

## Inspect instructions and scan references

`sweep` decodes forward from an RVA and reports its proposed extent and stopping reason. `--to-boundary` continues past returns to the next boundary. It does not write metadata or establish function ownership.

```bash
diffzilla sweep "PROJECT" --image "ORIGINAL_EXE" --rva "ENTRY_RVA" --to-boundary
```

`discover-function` follows native branches and supported absolute DWORD tables, reporting primary storage, executable spans, shared/detached targets, exits and uncertainty. Replace `ENTRY_RVA` with a hexadecimal value such as `0x1000` appropriate to your image. The command is read-only; inspect its evidence before defining storage through the editor or an explicit edit request.

```bash
diffzilla discover-function "PROJECT" --image "ORIGINAL_EXE" --rva "ENTRY_RVA"
```

Once storage belongs to a module, preview a reference scan:

```bash
diffzilla scan "PROJECT" --image "ORIGINAL_EXE" --module "MODULE" --preview
```

```bash
diffzilla scan "PROJECT" --image "ORIGINAL_EXE" --module "MODULE"
```

Scan can instead target one `--contribution ID` or an RVA range with `--rva START --end END`; exactly one scope is required. Saved new proposals are unresolved. Counts distinguish unbound, unchanged, updated, withdrawn and disagreeing findings. Decide references explicitly through an edit request; scanning is not acceptance. [Analysis](../development/analysis.md) explains the scanner's boundaries and repeated-scan rules.

## Preview and commit an edit

Write a UTF-8 TOML request outside canonical metadata, or under `.local/`. Put the exact digest from `inspect` in `base_digest`; do not invent a digest or omit the stale-state guard. This request changes an existing accepted reference's anchor while preserving its intended destination:

```toml
schema_version = 1
description = "Change the reference anchor"
base_digest = "EXACT_MAPPING_DIGEST_FROM_INSPECT"

[[edit]]
op = "rebind"
id = "REFERENCE_ID"
to = "SYMBOL_OR_CONTRIBUTION_ID"
```

```bash
diffzilla edit "PROJECT" --changes "REQUEST.toml" --preview
```

Read the before/after digests, affected paths, byte counts and entity IDs. Preview writes no canonical files. Commit the same request only after reviewing it:

```bash
diffzilla edit "PROJECT" --changes "REQUEST.toml"
```

A stale saved base refuses the group. Operations run in order and validate the final structure together, so ownership changes can move dependent records in the same group. Unknown keys, wrong types, missing identities and invalid final structure fail rather than being guessed.

Use `symbol`, `contribution`, `module` and other record operations for explicit field changes; use `decide` to accept, reject or reopen reference candidates. Acceptance requires an owner and target. `rebind` preserves an already known destination; a `relocation` edit is needed when intentionally setting a target/addend or giving an unbound relocation its first target. The [edit-request reference](../reference/edit-requests.md) owns exact fields, optional-value clearing and boundary rules.

Changed commits print **Saved change ID**. A no-op rewrites no canonical bytes and creates no receipt. See [Saving and undoing](saving.md) for receipt reversal, stale writes and automatic journal recovery.

## Import a names list

A names list is a CSV file of `address,name[,size][,kind]` rows; [Importing a names list](importing.md) describes the format. Preview it first:

```bash
diffzilla names-list "PROJECT" --image "ORIGINAL_EXE" --file "NAMES.csv" --preview
```

The preview counts the names to add, the rows already in the mapping, the sizes to add and the skipped rows, and lists every skipped row with its line and reason. It writes nothing. Apply the same file:

```bash
diffzilla names-list "PROJECT" --image "ORIGINAL_EXE" --file "NAMES.csv" --apply
```

`--apply` adds the names as one saved change and prints its change ID. When few of the list's function addresses are called, stored or exported in the original, the list may be for another executable: `--apply` then writes nothing and returns 3. If the list is for this executable, run it again with `--confirm-uncalled-functions`. `--format json` prints the counts and every row as JSON.

`diff --mode image --name-proposals NEW_FILE` writes the names that comparisons with your objects confirm as a names list with a `ticked` column. Only ticked rows are applied. Add `--rename-ticked` to let a ticked row also change the name of a symbol that already has another name at that address.

## Create modules from your objects

`create-module` writes a module for an object into the mapping and makes it own the object's paired symbols, except COMDATs and names that are not unique. Preview it for one object, or with `--all` for every object in the objects folder:

```bash
diffzilla create-module "PROJECT" --image "ORIGINAL_EXE" --rebuilt-root "OBJECTS_FOLDER" --object "OBJECT_PATH" --preview
```

```bash
diffzilla create-module "PROJECT" --image "ORIGINAL_EXE" --rebuilt-root "OBJECTS_FOLDER" --object "OBJECT_PATH" --apply
```

The preview compares the objects, prints the review rows as JSON and changes nothing in the mapping. `--apply` uses the objects as the last `--preview` compared them, and writes nothing when the mapping, the settings, the project path, `--rebuilt-root` or the request (`--object`, `--all`) differs from that preview; preview again in that case. An object rebuilt after the preview is left alone and the rest is applied. To choose rows yourself, add `--preview-file NEW_FILE` to the preview, change the `ticked` fields of symbols and relocations in that file, then apply with `--include-ticked FILE`.

`move-symbol-owner` moves one original symbol (`--symbol`, its stable ID) to the module of the object that defines it (`--object`). It follows the same rule: run it with `--preview`, then with `--apply`, which writes nothing when the mapping, the settings, the project path, `--rebuilt-root`, `--object` or `--symbol` differs from that preview, or when that object changed after it.

`mark-not-in-original PROJECT --object OBJECT --symbol LINKAGE_NAME [--note NOTE]` marks a symbol of your object that the original does not have, so it leaves the to-do lists. `unmark-not-in-original` with the same `--object` and `--symbol` removes the mark. Both save at once.

## Check and export

```bash
diffzilla check "PROJECT" --module "MODULE" --image "ORIGINAL_EXE"
```

With no `--image`, backing remains unchecked. A module check includes referenced anchors' allocations; omit `--module` for the whole project. Then [export](exporting.md) the saved module to a new directory:

```bash
diffzilla export "PROJECT" --module "MODULE" --image "ORIGINAL_EXE" --out "NEW_OUTPUT"
```

Use `--all` instead of `--module` for per-module outcomes across the project. `repack PROJECT --out NEW_DIRECTORY` is a separate saved-metadata repartitioning operation: it does not change identities, rerun conversion or overwrite the source.

Exit status 0 means command success; argument errors return 2 and metadata/I/O/export failures return 1. `check` returns 3 for semantic errors. Whole-project export returns 3 when any module is blocked, despite publishing the mixed-result package. Do not interpret that package as all modules passing.

Return to the [documentation index](../index.md), or use [Automation](automation.md) for long-lived views, drafts and guarded service publication.
