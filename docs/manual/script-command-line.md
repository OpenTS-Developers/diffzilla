# Working from the command line

The `diffzilla` command line reads the same projects as the [desktop app](map-editor.md). From a script you can inspect a project and check it, preview grouped edits and commit them with receipts, import names lists, and export saved modules, without Qt or an MCP host. It reads the original executable as data and never runs it.

Before you start: get a `diffzilla` executable (see [Building](../development/building.md)). Every command and option is in the [CLI reference](../reference/cli.md). Comparing objects from a script is in the [`diff` command reference](../reference/diff-command.md).

## Set up your shell

The supported build of diffzilla is Windows x64. Input images are PE32/x86 and output objects are i386 COFF.

The examples assume `diffzilla` is on `PATH`. Replace each quoted placeholder with your own path or saved ID:

| Placeholder | Means |
|---|---|
| `PROJECT` | A folder that contains `project.toml` |
| `MODULE` | A unique module name or a stable ID |
| `ORIGINAL_EXE` | The project's original executable |
| `ENTRY_RVA` | A hexadecimal RVA in that executable, such as `0x1000` |

Each `bash` block is one command, and also works in PowerShell. Run repository scripts from the repository root. Git Bash accepts the forward-slash paths shown here.

## Create a project from an executable

1. Create the project in a folder that doesn't exist yet:

   ```bash
   diffzilla new "NEW_PROJECT_DIRECTORY" --image "ORIGINAL_EXE" --name "PROJECT_NAME"
   ```

   The new project contains the image's identity and its logical sections. It doesn't own any code or data yet.

2. If the image has imports, preview the import symbols:

   ```bash
   diffzilla seed "PROJECT" --image "ORIGINAL_EXE" --preview
   ```

3. Save them:

   ```bash
   diffzilla seed "PROJECT" --image "ORIGINAL_EXE"
   ```

Seeding saves one change with a receipt. If a symbol or allocation already claims the import table, `seed` refuses, so running it twice is an error.

## Inspect a project

Inspect a project before you edit it:

```bash
diffzilla inspect "PROJECT"
```

The report gives the mapping's snapshot digest, which an edit request needs. It works even when some facts are still unresolved. To see one record, add `--module MODULE` or `--reloc REFERENCE_ID`. Names can change, so use stable IDs in edits.

## Find a function and scan its references

1. Decode forward from an address to see where the code seems to end:

   ```bash
   diffzilla sweep "PROJECT" --image "ORIGINAL_EXE" --rva "ENTRY_RVA" --to-boundary
   ```

   `sweep` reports the extent it proposes and why it stopped. With `--to-boundary` it continues past returns to the next boundary.

2. Follow the function's branches and supported absolute DWORD jump tables:

   ```bash
   diffzilla discover-function "PROJECT" --image "ORIGINAL_EXE" --rva "ENTRY_RVA"
   ```

   The report gives the function's main storage, its code spans, shared or detached targets, exits and what is uncertain. Both commands only read. Check the report, then define the storage in the [editor](map-editor.md) or with an edit request.

3. Once the storage belongs to a module, preview a reference scan:

   ```bash
   diffzilla scan "PROJECT" --image "ORIGINAL_EXE" --module "MODULE" --preview
   ```

4. Save the proposals:

   ```bash
   diffzilla scan "PROJECT" --image "ORIGINAL_EXE" --module "MODULE"
   ```

Instead of a module, `scan` can cover one allocation (`--contribution ID`) or an RVA range (`--rva START --end END`). Use one scope at a time. The new proposals are saved as relocations, some of them without a target, and the counts tell apart unbound, unchanged, updated, withdrawn and disagreeing findings. A scan doesn't accept anything: decide each reference with an edit request. [Analysis](../development/analysis.md) describes what the scanner looks at and what a repeated scan does.

## Preview and commit an edit

1. Write a UTF-8 TOML request file outside the project's saved files, or under `.local/`. Copy the digest from `inspect` into `base_digest`. Don't make up a digest or leave it out: it is what stops the edit from applying to a project that has changed since. This request moves an accepted reference to a new anchor and leaves its destination as it is:

   ```toml
   schema_version = 1
   description = "Change the reference anchor"
   base_digest = "EXACT_MAPPING_DIGEST_FROM_INSPECT"

   [[edit]]
   op = "rebind"
   id = "REFERENCE_ID"
   to = "SYMBOL_OR_CONTRIBUTION_ID"
   ```

2. Preview it:

   ```bash
   diffzilla edit "PROJECT" --changes "REQUEST.toml" --preview
   ```

   Read the digests before and after, the affected paths, the byte counts and the entity IDs. A preview writes nothing to the project.

3. When the preview is right, commit the same request:

   ```bash
   diffzilla edit "PROJECT" --changes "REQUEST.toml"
   ```

A commit that changes something prints **Saved change ID**. A request that changes nothing writes nothing and creates no receipt. If the saved project no longer matches `base_digest`, the whole request is refused. The operations run in order and the final result is checked as a whole, so one request can change an owner and move the records that depend on it. Unknown keys, wrong types, missing IDs and an invalid result fail instead of being guessed.

The [edit-request reference](../reference/edit-requests.md) lists every operation: `rebind` leaves a known destination unchanged, `relocation` sets a target or addend, including the first target of an unbound relocation, `decide` restores relocations or strikes them out, and restoring one needs an owning allocation. Record operations such as `symbol`, `contribution` and `module` change single fields. [Saving and undoing](project-saving.md) covers reversing a receipt, refused stale writes and journal recovery.

## Import a names list

A [names list](map-importing.md) is a CSV file of `address,name[,size][,kind]` rows, with optional columns for statics and second names.

1. Preview it:

   ```bash
   diffzilla names-list "PROJECT" --image "ORIGINAL_EXE" --file "NAMES.csv" --preview
   ```

   The preview counts the names to add, the rows already in the mapping, the sizes to add and the skipped rows, and lists each skipped row with its line and reason. It writes nothing.

2. Apply the same file:

   ```bash
   diffzilla names-list "PROJECT" --image "ORIGINAL_EXE" --file "NAMES.csv" --apply
   ```

   The names are saved as one change, and the command prints its change ID.

If few of the list's function addresses are called, stored or exported in the original, the list may be for another executable. `--apply` then writes nothing and returns 3. If the list is for this executable, run it again with `--confirm-uncalled-functions`.

`diff --mode image --name-proposals NEW_FILE` writes the names that your objects confirm as a names list with a `ticked` column, and only ticked rows are applied. With `--locate` it also finds functions by their code, which is how you [name an original without names](map-without-names.md). A row that would rename a symbol is not ticked. To apply it, set `ticked` to 1 and add `--rename-ticked`.

## Create modules from your objects

`create-module` adds a module for an object to the mapping and gives it the object's paired symbols, except COMDATs and names that aren't unique.

1. Preview it for one object, or with `--all` instead of `--object` for every object in the objects folder:

   ```bash
   diffzilla create-module "PROJECT" --image "ORIGINAL_EXE" --rebuilt-root "OBJECTS_FOLDER" --object "OBJECT_PATH" --preview
   ```

   The preview compares the objects and prints the rows as JSON. It doesn't change the mapping.

2. Apply it:

   ```bash
   diffzilla create-module "PROJECT" --image "ORIGINAL_EXE" --rebuilt-root "OBJECTS_FOLDER" --object "OBJECT_PATH" --apply
   ```

`--apply` uses the objects as the last preview compared them. If the mapping, the settings, the project path, `--rebuilt-root`, `--object` or `--all` differ from that preview, it writes nothing, and you preview again. An object rebuilt after the preview is left out, and the rest is applied. If an object couldn't be read and has changed since, nothing is written, and you preview again. The same goes for a library listed by its own path, but not for one found in a listed library folder. An object with no ticked row gets no new module, and the output says so.

To choose the rows yourself, add `--preview-file NEW_FILE` to the preview, change the `ticked` fields of symbols and relocations in that file, and apply with `--include-ticked FILE`.

`move-symbol-owner` moves one original symbol (`--symbol`, its stable ID) to the module of the object that defines it (`--object`). Run it with `--preview` and then `--apply`, as above. `--apply` writes nothing when the mapping, the settings, the project path, `--rebuilt-root`, `--object` or `--symbol` differ from the preview, or when the object changed after it.

`mark-not-in-original PROJECT --object OBJECT --symbol LINKAGE_NAME [--note NOTE]` marks a symbol of your object that the original doesn't have, which takes it off the to-do lists. `unmark-not-in-original` with the same `--object` and `--symbol` removes the mark. Both save at once.

## Check and export

1. Check the module:

   ```bash
   diffzilla check "PROJECT" --module "MODULE" --image "ORIGINAL_EXE"
   ```

   Without `--image`, the file bytes behind the mapping aren't checked. A module check includes the allocations of the anchors it refers to. Leave out `--module` to check the whole project.

2. [Export](project-exporting.md) the saved module to a new folder:

   ```bash
   diffzilla export "PROJECT" --module "MODULE" --image "ORIGINAL_EXE" --out "NEW_OUTPUT"
   ```

Use `--all` instead of `--module` to export every module and get a result for each. `repack PROJECT --out NEW_DIRECTORY` is a separate operation that splits the saved tables differently into a new folder. It doesn't change IDs, convert anything again or overwrite the source.

## Prepare compile records for the build panel

A `compile_commands.json` file gives **Build > Build types…** the compile line of each object, and its lines can be copied into the [build panel](build-from-workspace.md)'s commands. These commands make that file when your build doesn't.

To see the VC5, VC6 or Watcom environment that the panel would derive:

```bash
diffzilla toolchain-env "C:/Program Files/Microsoft Visual Studio" --profile msvc6
```

For another toolchain, `toolchain-env SCRIPT --capture` runs its setup script once and lists what it changes:

```bash
diffzilla toolchain-env "ABSOLUTE_SETUP_SCRIPT.bat" --capture
```

To read the compile commands of one configuration from a Developer Studio `.dsp` project or its exported `.mak` file (it doesn't build anything):

```bash
diffzilla msdev-import Project.dsp --configuration "Project - Win32 Release" --compile-commands compile_commands.json
```

The [Developer Studio import rules](../reference/build-commands.md#developer-studio-import) say how options and configurations are chosen.

If your build passes options in response files, as MSDEV does, record it instead:

1. Open a prepared toolchain shell, or apply a toolchain environment from `toolchain-env`, so the build gets its compiler variables.
2. Run the build through the recording stand-ins. Give the build program and the folder of the real `cl.exe`, `link.exe`, `lib.exe` and `ml.exe` as absolute paths. For MSDEV, include `/USEENV` in its arguments so it takes `PATH` from the environment and finds the stand-ins:

   ```bash
   diffzilla record-build "ABSOLUTE_BUILD_PROGRAM" --real-tools "REAL_TOOLS_FOLDER" --log "NEW_BUILD_LOG" --arguments "BUILD_ARGUMENTS"
   ```

3. Turn the log into compile records with the response files written out in full:

   ```bash
   diffzilla record-log "NEW_BUILD_LOG" --compile-commands "NEW_compile_commands.json"
   ```

4. Choose the new file in **Build > Build types…**, or copy a compile line from it into **Build one object**.

`diffzilla-record.exe` must be installed beside `diffzilla.exe`. [Recorded builds](../reference/cli-build.md#record-build) in the CLI reference covers manual stand-in setup, the log format and the replay scripts `record-log` can write.

## Check the exit status

Scripts can test the exit status of every command:

| Status | Means |
|---|---|
| `0` | The command succeeded. |
| `1` | Metadata, input or output failed, or the command refused the operation. |
| `2` | The command line has an error, such as a missing or unknown option. |
| `3` | `check` found semantic errors, a whole-project export blocked a module, or a gate such as a score threshold failed. |

A whole-project export that returns 3 still publishes its package, with a result for each module. Don't treat that package as all modules passing. The full table is in [exit status](../reference/cli.md#exit-status).

For long-lived views, drafts and background jobs, use [Automating with MCP](script-mcp.md) instead.

[Documentation index](../index.md) · [CLI reference](../reference/cli.md) · [Automating with MCP](script-mcp.md)
