# Diff type inputs reference

This page lists how `diffzilla diff` reads type-server PDBs and type objects, and the `type-build` command that makes type objects. The other `diff` options are in the [diff command reference](diff-command.md). For the desktop app, see [Comparing data](../manual/compare-data.md).

## PDBs and types

### One symbol

```bash
diffzilla diff "PROJECT" --image "ORIGINAL_EXE" --rebuilt-object "UNIT.obj" --symbol SYMBOL_ID --type-pdb "SELECTED.pdb" --format json
```

`--type-pdb PDB` supplies the VC5/VC6 type-server PDB for a rebuilt object compiled with `/Zi`.

- **Where.** Saved-project and package single-symbol comparisons, including a selected archive member. In a saved-project comparison, it overrides the unit's configured PDB.
- **Matching.** Neither this option nor **Type PDB…** opens the PDB path recorded in the object. A renamed or moved PDB works when its signature matches the object's reference and its age is at least the requested age. An older or mismatched file is refused.
- **`/Z7` objects** already contain their types and do not accept an unrelated PDB.
- **Formats.** Other PDB formats are not supported.
- **Not for** aggregate or image runs, which use a PDB map or saved defaults.
- **Reading.** The file must be readable. On Windows the read handle denies write and delete sharing, so a compiler that has the file open can make the read fail; retry after that build finishes.
- The selection does not edit mapping metadata or build options. The fields are in [PDB fields](diff-reports.md#pdb-fields).

### Several units

- **Saved defaults.** A unit can set `type_pdb_path` in its `diff.toml` unit table ([comparison settings](diff-settings.md#settings-file)). Saved single-symbol comparisons and aggregate reports read it relative to the rebuilt root; an aggregate `--rebuilt-root` also supplies the root. The setting changes what is compared, not the project's compiler or flags.
- **`--type-pdb-map CSV`.** A run-specific override for saved-project and package aggregate reports. It replaces the saved defaults for the run; a header-only file selects no PDBs and turns the defaults off.
- **Sharing.** Aggregate runs read a PDB shared by several units once per report, by resolved path, and check signature and minimum age per object.
- **Refusals.** After a refused PDB choice, the report still gives the known raw byte coverage. The unit is incomplete and gets no match credit, which masks cannot restore, and thresholds fail for required incomplete content.

| PDB map rule | Value |
|---|---|
| Header | `unit,pdb` |
| `unit` | An exact comparison-unit ID. Unknown or duplicate IDs are refused. |
| `pdb` | An absolute path, or relative to the CSV's folder. Empty paths are refused. |
| Line ends | LF or CRLF |
| CSV size | 512 KiB |
| Units | 4,096 |
| PDB bytes read for the selection | 4 MiB |
| Input budget shared by PDB records and objects | 512 MiB |

### Find PDBs automatically

`--discover-type-pdb` lets a saved-project aggregate report or an image-mode run find PDBs on its own. Package reports refuse it.

- **Lookup.** A `/Zi` object gives its type-server PDB. For each unit without a selected or saved PDB, the report tries that recorded path when it is absolute, then the same file name in the rebuilt object's directory, and uses the first PDB whose signature and age match.
- **Result.** The unit row (in image mode, the input row) gives the PDB in `discovered_pdb`. When no PDB is found or none matches, the row reports the object's own type records and lists each candidate under `diagnostics`. A missing PDB changes nothing else.
- **Cache.** Discovering reports are not cached.
- In the desktop app, the same is **Find type PDBs from objects** on the Project page and **Find PDB** on the Symbol page ([Read types from a PDB](../manual/compare-data.md#read-types-from-a-pdb)).

### PDBs in image mode

`--mode image --rebuilt-root DIR --type-pdb-map FILE` uses the same `unit,pdb` CSV. Without the map, it uses the saved unit PDB defaults relative to `DIR`. A header-only map turns those defaults off.

- **Contexts.** A root scan matches standalone objects through unique configured object paths, and archive members through unique library and member records, before it selects a PDB. Duplicate member names and duplicate library file names are ambiguous and do not choose a copy. Equal symbol names do not select a PDB.
- **Unknown inputs** use their own type records. Selected units without a context are listed in `unapplied_type_units`.
- **Partial modules.** If only some units of a module were supplied, `partial_unit_modules` lists that module, and it is not checked for unbuilt definitions.

For one object with any file name, give its unit:

```bash
diffzilla diff PROJECT --image ORIGINAL_EXE --mode image --rebuilt-object UNIT.obj --input-unit UNIT_ID --type-pdb-map types.csv
```

- **`--input-unit ID`** is an exact comparison-unit ID. It describes the input; it does not filter original pairing. It needs one rebuilt input, and root scans refuse it and `--archive-member`.
- **Libraries.** Add `--archive-member name:UNIT.obj`, or the `id:IDENTITY` of an archive that was read. A unit given with `--input-unit` applies to one selected member, never to a whole library. A member name follows the [selection rules](diff-command.md#archive-members). Image mode has no symbol to choose between matching members, so an ambiguous name refuses and needs an identity.
- **Maps.** A single-file PDB map needs `--input-unit`. Without a map, an input unit's saved PDB default uses its saved rebuilt root.
- **Without `--input-unit`,** a selected member is compared with its own type records and takes no project PDB default.
- **Ownership.** Input context does not change mapping ownership. Neither option changes mapping data or builds anything.
- If a selected PDB is missing or does not match, the report gives the raw geometry and marks the result incomplete.

## Type builds

```text
diffzilla type-build COMPILE_COMMANDS --profile msvc5|msvc6 --out DIR (--file SOURCE | --record INDEX)
                 [--compiler EXE] [--project-root DIR] [--headers LIST] [--coordination DIR] [--timeout SECONDS] [--approve FINGERPRINT]
```

When the real build uses `/Zi` and its PDB is not available, or you want full CodeView types without changing the real build, `type-build` compiles the unit once more on its own with `/Z7`.

```bash
diffzilla type-build compile_commands.json --profile msvc6 --out .local/diffzilla/types --file src/UNIT.cpp
```

| Option | Meaning |
|---|---|
| `COMPILE_COMMANDS` | A `compile_commands.json` file. |
| `--profile msvc5\|msvc6` | The compiler family. |
| `--out DIR` | Where the type object and receipt are published. |
| `--file SOURCE` | The source whose compile record is used. |
| `--record INDEX` | The record to use when several compile the same source. |
| `--compiler EXE` | The compiler, when the record gives a bare `cl`. |
| `--headers LIST` | A file with one header path per line, hashed into the receipt. |
| `--approve FINGERPRINT` | Runs the reviewed command. |
| `--project-root DIR` | The project root that the compile record is resolved against. Default: the folder of `COMPILE_COMMANDS`. |
| `--coordination DIR` | The build-lock folder. Default: the machine-local folder that desktop builds use. Required when that folder is not available. |
| `--timeout SECONDS` | The time limit for the approved run, 1 to 86400. Default: 600. |

- **Watcom projects.** **Build types…** in the app gives a reason instead of the file dialog when the project's compiler is watcom10.5 or watcom10.6, because a type build runs Visual C++. The command reads no project, so it does not check this.
- **Review first.** Without `--approve`, the command only prints the type command for review: the compiler, its working folder, its arguments with `/Z7` and every output redirected to a private folder under `--out`, and the command's fingerprint. Nothing runs. To run it, repeat the command with `--approve FINGERPRINT`. A changed record, compiler, option or environment changes the fingerprint, and a stale one is refused.
- **Coordination.** The approved run takes the same machine-local build reservation as desktop builds ([build coordination](build-commands.md#build-coordination)). It refuses to start while a build is running and blocks desktop builds until it finishes.
- **Environment.** `CL` and `_CL_` are cleared after their options are merged into the command, and `TEMP` and `TMP` point at the private folder.
- **Real build untouched.** Its object, PDB and precompiled header are never read or written.
- **Output.** When the compiler succeeds, diffzilla publishes `UNIT-HASH.obj` and `UNIT-HASH.types.json` in `--out` and removes the private folder. The receipt records the compile record, the command fingerprint, the hashes of the compiler, the source and the listed headers, and the object hash.
- **Incremental builds** are refused.
- **Precompiled headers.** A record that uses `/Yu` is compiled with `/Yc` and the same header instead: the header is precompiled again from this unit, with this record's options, into the private folder. Unlike `/Yu`, this also compiles any code before the header's `#include` line, which a `/Yu` build skips. `/YX` is dropped.
- **Dependencies.** Before compiling, the approved run preprocesses the same record once with `/E`, under the same reservation, to find every file the compiler opens. Nothing is written. Those files join the hashed inputs, and the receipt also records where the include search could have found a different file, and the compiler's own files. If anything changes while the type build runs, or the `/E` pass fails, the receipt falls back to `"dependency_coverage": "listed-only"`.

### When a type object is current

A type object is **current** while all of its recorded dependencies are unchanged: the same bytes in every opened file and compiler file, and no new file where the include search would have found it first. Each use checks this again, so a later header edit, or a new header earlier in the search path, makes it stale, and the annotation gives the first change. Current or not, a type object is only a hint (`"use": "hint"`).

```bash
diffzilla diff "PROJECT" --image "ORIGINAL_EXE" --symbol SYMBOL_ID --type-object .local/diffzilla/types/UNIT-HASH.obj --format json
```

- **Use.** `--type-object OBJ` passes one to a saved-project single-symbol comparison. The type object is checked against its receipt first.
- **Result.** The rebuilt side gains an annotation with the declared type and size, and JSON gains `base_type_hint` with the type, its members and the receipt's fingerprint.
- **No effect on** extents, the data scope, masks or scores. The type object itself is never compared or linked.

[Diff command reference](diff-command.md) · [Diff report reference](diff-reports.md) · [Documentation index](../index.md)
