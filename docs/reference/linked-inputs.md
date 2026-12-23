# Linked inputs reference

This page lists the rules for the linker map, the objects list, the checks they add and the symbol and object scores that need them. For how to add them, see [Adding a MAP and an objects list](../manual/linked-map-and-objects.md). The other inputs and results are in the [linked comparison reference](linked-comparison.md).

## Linker map

- **Matching.** A LINK map must match the linked executable's COFF timestamp and preferred base. Inconsistent entry or segment addresses refuse the map. Masks cannot override these checks.
- **Entry point.** The entry check accepts verified, limited chains of relative jumps, as the VC6 incremental linker writes them. Entry segments without an anchor are unknown.
- **Format.** The reader supports the MS LINK PE32 map format, including the recorded VC5 and VC6 formats, and the [maps of Watcom's WLINK](#wlink-maps). It finds the format from the content. diffzilla never changes your build flags.
- **Report.** The report lists public and static names, raw object origins, point locations, unknown lines and declared group coverage. Duplicate names and addresses are separate records. Groups and symbol extents without an anchor are unknown. Group coverage gives no matching-byte credit.
- **Capability.** With a map, capability is **incomplete**. Symbol comparison still needs the linked objects' relocations and extents.
- **Origins.** Object paths in the map are inspection text. diffzilla does not open those objects.
- **No proof of one build.** A timestamp match does not prove that an executable, map and object set came from the same finished build.

### WLINK maps

diffzilla reads the maps that WLINK 10.x writes with `option map`. They give less than LINK's maps:

| Fact | In a WLINK map |
|---|---|
| Matching | The map has no timestamp and no preferred base. Its link time is local, without a zone. The executable's timestamp must follow that time by no more than the map's own `Link time`, rounded up, plus 2 seconds, or 60 seconds when the map has no such line. Whole quarter hours of a time zone are allowed for, so a map with a `Link time` of 14:57 or more is refused: any timestamp would match. The sections must also be the ones that the map's segments make: in the same order, large enough, and less than one file alignment larger. A map from another link made at almost the same time, with the same section sizes, cannot be told apart. Use the map and the executable of one link. |
| Addresses | `segment:offset`. The segment number is not a PE section number: the uninitialized data of a group is a section of its own, `.bss`. diffzilla works out each address from the section table. |
| C++ names | WLINK writes the readable form, which matches no object, unless you link with `option mangledname`. diffzilla says how many such names the map has. |
| Static symbols | Listed only with `option statics`. |
| Origins | `FILE.obj(SOURCE)` and `FILE.lib(MODULE)`. Use this text as `map_object`. With `sort global` the map has no origins, and an objects list cannot be drafted from it. |
| Placement | A segment is listed once for the whole link. WLINK does not list which part of it each object has. |
| Functions | The map does not say which symbols are functions. |
| Stack | The `STACK` segment has an address in the map and no space in the executable. It is not placed. |

- **Version 11.** WLINK 11 writes linear addresses. diffzilla refuses those maps.
- **Marks.** `s` marks a static symbol. The marks for unreferenced symbols, `*` and `+`, are not used.
- **Report.** `link_map.format` is `wlink`, `readable_names` counts the readable C++ names, and `timestamp`, `preferred_base` and the function flag of each symbol are null.

### Exported objects in WLINK

`wlink` reads the i386 COFF objects of an [export package](../manual/project-exporting.md) as it reads Watcom's own. The steps are in [Working on a Watcom program](../manual/build-watcom.md#link-exported-objects-with-wlink). Tried with WLINK 10.5, 10.6 and 11.0:

| In the exported object | WLINK 10.5 and 10.6 | WLINK 11.0 |
|---|---|---|
| Long names, relocations, uninitialized data | Read. | Read. |
| Alignment | Read. | Read. |
| COMDATs | The first copy is used, whether it comes from an exported or a Watcom object. Each further copy gives warning 1027. | The first copy is used. |
| COMMON symbols | Read. | Read. |
| Default of a weak symbol | Not used. Without another definition the name is undefined. | Used. With an alias-type weak symbol (characteristic 3) that also had a strong definition, the link succeeded, but the program crashed. |
| [Jump tables in front of a function](mapping-records.md#symbol-lead) | Part of the exported code. The object is the same with or without the symbol lead. | The same. |

- **`option eliminate`.** WLINK 10.5 and 10.6 can run forever when it is set and an object is COFF. Whether they do depends on the order of the code and data sections in the object, so the link can work with one module and not with another. Version 11.0 finished in the same cases.
- **Libraries and startup code.** Nothing in the original shows which libraries an object asked for, so an exported object asks for none. When many objects are exported ones, or the one that defines `main` is, name them in the link file:

  ```text
  library clib3r,plib3r,math387r,emu387
  reference _cstart_
  reference _fltused_
  ```

  `_cstart_` starts a console program and `_wstart_` a windowed one. `_fltused_` is for programs that print or read floating-point numbers. A library named here is searched before one that an object asks for, so library code can come in another order than in the original.
- **Segments.** The name of an exported section is that of its logical section, and `wlink` takes it for the segment name. An allocation in a logical section `BEGTEXT` or `DGROUP`, as the PE sections are called, therefore moves to another place in the link.
- **Bytes without an allocation** are missing from the object. Look for the 6-byte records in the segment `XI`: each one starts the constructors of a module, usually no name or reference points to it, and the link succeeds without it.
- **Pointers without an accepted relocation** are exported as numbers: the address in the original. The link gives no warning, and the program can crash when the code or data has moved. Export counts such pointers in data as [warnings](export-package.md#validation), but doesn't look for them in code.
- **Alignment that is not known** is exported as 1.

## Variant links

A variant link writes a map for an executable whose real build writes none. Pass the variant map with `--map`, the variant executable with `--variant-exe`, and the PE rules under which the two executables may differ with `--mask-rules`. The page has no variant input; use the command line.

- **Check.** The map is refused unless both images have the same geometry and the same bytes outside the selected rules, with the rules applied at the same offsets on both sides. Listed masks never take part in this check.
- **Timestamp.** The map's timestamp is then checked against the variant.
- **Report.** `link_map.variant` records the variant image hash, its timestamp, the rules and the number of excluded bytes.
- **VC5 and VC6.** A plain link differs from its `/MAP` variant only in the COFF timestamp, so `coff_timestamp` is enough. Debug and incremental links can differ in more than the timestamp. VC5 `/DEBUG /INCREMENTAL:YES` turns off incremental linking when `/MAP` is added.
- **Refused.** A variant linked with other inputs, another object order or other options.

## Objects list

The objects list (the link inputs manifest) is a JSON file:

```json
{
  "schema": "diffzilla.link-inputs",
  "schema_version": 1,
  "inputs": [
    {"id": "module", "map_object": "module.obj", "path": "build/module.obj"},
    {"id": "helper", "map_object": "runtime.lib:helper.obj",
     "path": "build/runtime.lib", "member": "helper.obj"}
  ]
}
```

| Key | Where | Meaning |
|---|---|---|
| `schema` | Root | `diffzilla.link-inputs`. Required. |
| `schema_version` | Root | The integer `1`. Required. |
| `inputs` | Root | A non-empty array. Required. |
| `map_sha256` | Root | Optional. Pins the map. A list that pins another map is refused, and the message says to draft it again or remove the key. Every link writes a new map, so pin it only for a map you keep. |
| `image_sha256` | Root | Optional. Pins the linked executable. |
| `id` | Input | A unique ID. Required. |
| `path` | Input | The object or archive. Absolute, or relative to the manifest directory. Required. |
| `map_object` | Input | The origin as the map prints it, case-sensitive. Required unless `map_object_hex` is given. |
| `map_object_hex` | Input | The raw origin bytes, two hex digits per byte, for origins that are not valid UTF-8. Replaces `map_object`. |
| `member` | Input | For an archive: the member name, or `id:IDENTITY`. The name follows the [member selection rules](diff-command.md#archive-members), so `config.obj` and `objects/vqalib/config.obj` also find a member stored as `objects\vqalib\config.obj`, but `audio\config.obj` does not find `video\config.obj`. Use the ID when several members match. |
| `unit` | Input | Optional. Binds the input to a comparison object by its ID. |
| `object_sha256` | Input | Optional. Pins the object bytes, also for an archive member. |
| `container_sha256` | Input | Optional. Pins the whole archive. Needs `member`. |
| `map_lines` | Input | Optional. 1-based line numbers of public or static symbol rows in the map, such as `[42, 57]`. Needs `map_sha256`. |

- **Hashes** are 64 lowercase hex digits.
- **map_lines.** Each row must have the input's origin, and a row can be claimed only once. Each list has 1 to 4,096 entries. Use it to choose between ambiguous origins.
- **Reading.** Only the listed objects and archive members are read. Unknown and duplicate JSON keys are refused. Nesting is limited to depth 8. The manifest and its inputs share one memory budget.
- **Ownership.** An input binds to a comparison object only through `unit`. Its `id` and file name do not decide ownership.

## Drafted objects lists

**Prepare objects list** on the page, and `diffzilla link-inputs` on the command line, draft the list from the map and the project. Each object origin in the map becomes one input, in map order.

| Map origin | Input | `unit` |
|---|---|---|
| `unit.obj` | The object below the objects folder at the path of the one comparison object with that file name. The path comes from `diff.toml` when it gives one for that object. | That object |
| `LIB:member.obj`, with a library record for that archive and member | That member of the recorded archive | The library module's comparison object |
| `LIB:member.obj`, without a record | The one member of the archive with that file name, under the name the archive stores, which can include the path LIB was given (such as `o2\objects\member.obj`) | The comparison object with the member's file name. If several have it, the one in a folder named after the archive. Otherwise none. |
| `kernel32:KERNEL32.dll`, a DLL in an import library, with or without a library record | None. LINK makes the thunks and IAT entries from the archive's import records, and the [Imports](linked-imports-resources.md#imports) check compares them. The draft gives one note per DLL with the number of records, such as `kernel32:KERNEL32.dll: 768 import records; LINK makes the thunks and IAT entries, compared under Imports`. | None |

- **Libraries.** A link that takes a library instead of a reference object lists its members in the map as `LIB:member.obj`. Without `--library-root`, and always on the page, the draft looks for an archive in the objects folder, the folder above it, the map's folder and then the folders of `library_paths`, in that order. A `library_paths` entry that is a folder is searched; for any other entry, its folder is. Network paths are not searched. With `--library-root`, which can repeat, it looks only in the given folders, in order.
- **C runtime.** The C runtime library (for VC5 and VC6, `LIBC.lib`) is found like any other library: the map lists its members as `LIBC:member.obj`, and the draft looks for `LIBC.lib` in the folders above. The draft looks in the compiler's own folders only when `library_paths` names them. Add the folder to `library_paths`, copy the library into one of the searched folders, or give its folder with `--library-root`. Its members define absolute symbols such as `__except_list` that the map does not list. When the draft leaves out a C runtime library (`LIBC`, `LIBCMT`, `MSVCRT` and their debug forms), the page and `link-inputs` say so: functions with exception frames stay unfinished until it is in the list. They also name any other library they could not find.
- **Archive names.** The map prints a library without its extension, so the draft adds `.lib`. With a library record, the draft uses the archive file name in the record.
- **Left out.** An origin that cannot be bound or found is reported and left out, because the manifest refuses missing inputs. This includes every member of a library that is in none of the searched folders.
- **Output.** The page writes the list beside the map, never over an earlier one, and starts using it. The command prints it, or writes it to a new file with `--out`. The draft does not pin the map, so it still applies after a relink.
- **Older drafts.** Drafts from 0.4.3 and earlier have `map_sha256`, so the next link refused them. When the page reads a list beside the map named `<map name>.link-inputs.json` or `<map name>.link-inputs-N.json`, with only the keys a draft writes, it removes `map_sha256` from the file first. A list with any other name or key is read as it is.
- **Offer.** When the objects list is missing, cleared under **Inputs…** or refused, the **To do**, **Objects** and **Code / data** tabs offer **Prepare objects list**. After a change under **Inputs…**, the button works again after the next refresh.
- **Review** the bindings before you use a draft.

See the [CLI reference](cli.md) for the `link-inputs` options.

## Object checks

With an objects list, the report checks each listed object against the linked executable.

- **Placement.** Sections with a unique anchor are placed. Their literal bytes are compared, and their DIR32 and REL32 fields are checked.
- **Absolute symbols.** An ABS zero is an absolute value, also when another input defines it, such as `__except_list` from the C runtime.
- **Discarded COMDAT copies.** A field that points to a public COMDAT whose copy in its own object the linker discarded (selection any, same size, exact match or largest) takes the address of the one map public of that name: the copy the linker used (`selected-comdat-copy`).
- **Sections placed by their fields** (`field-placed-section`). A section the map does not list, such as an exception table or a file static, is placed from the fields that refer to it. When every field in placed sections agrees on one address and the section's non-zero bytes are there, the section takes that address. Placed sections lend their fields in turn: that is how a function reaches its exception stub, and the stub its tables. This is weaker than a map line, so it has its own name, with counts of sections placed this way, of sections whose fields disagreed and of sections whose bytes were not there. A section whose public name the map lists is never placed this way, and neither is reserved storage such as `.bss`, which has no bytes to check.
- **Weak externals.** A field that points to a weak external, such as a vftable slot to a vector deleting destructor (`??_E…`) whose default is the scalar one (`??_G…`), takes the address of the map public with the weak name. Without that line it takes the address of the default symbol, found by the rules above (`weak-default`). When both give an address and they differ, the field is a mismatch. The field keeps the weak name, so the comparison treats it as in object mode.
- **Still listed.** Unplaced or ambiguous sections, static targets that nothing places, weak externals that neither the map nor their default resolves, and unsupported expressions.
- **No credit.** These checks compare the inputs with the linked image. They add no original matching credit on their own.
- **Masks** do not hide failed checks. The raw identity gates do not change.
- **Failures** can also mean a linker transform diffzilla does not support, or an out-of-date build set.

## One mapped symbol

`--symbol SYMBOL_ID --link-input ID` compares one mapped symbol. It needs a saved project, `--map` and `--link-inputs`.

- **Options.** `--link-input` is the objects list entry ID. `--unit` chooses the comparison object when the mapping needs one. `--base-symbol` chooses a rebuilt linkage name.
- **Pairing.** Saved manual pairs and the project's comparison criteria apply.
- **Bytes.** The mapped original bytes are compared with the linked executable's bytes, using separately sized COFF definitions and verified linked relocations. Addresses can move on both sides without becoming code differences.
- **Jumps.** A verified jump path with a zero addend can account for an incremental entry, or for two import stubs that use the same declared IAT slot. Its raw relocation word is still shown, and `thunk_fields` counts it apart from direct matches. Other named entries, different IAT slots and unresolved paths prevent this.
- **Result.** Strict and code-only scores, data statistics, relocation findings and the symbol's RVA change.
- **Incomplete.** Unknown extents, ambiguous placement, out-of-date objects and linker transforms that are not resolved leave the result incomplete. Ordinary data without its own rebuilt extent can show 100% of observed bytes but cannot pass a threshold. Masks cannot complete a failed object check.
- **Threshold.** `--score strict|code-only` chooses the score for `--fail-under`. See [gates and exit status](linked-comparison.md#gates-and-exit-status).
- **Coverage.** No selected score covers the whole image. Capability is still **incomplete**.

## Mapped objects

`--all`, or `--unit UNIT`, compares mapped objects. Each objects list entry binds to its comparison object through `unit`, separately from its `id`:

```json
{"id":"compiler-output","unit":"unit-id","map_object":"unit.obj","path":"build/unit.obj"}
```

- **Needs** a saved project, `--map` and `--link-inputs`. `--link-input` and `--base-symbol` do not apply.
- **Uses** saved pairs, criteria, ignores, fold routing and record and data statistics. It reads the linked executable's bytes and counts shared physical data tails once.
- **Missing bindings** leave the object incomplete. IDs and file names do not imply ownership.
- **Types.** `--type-pdb-map CSV` chooses PDBs by comparison object ID, with a `unit,pdb` header. Project defaults also apply. A refused type selection is incomplete.
- **Scores and thresholds** cover mapped definitions. Missing bindings and unconfirmed scopes fail score gates. The original-section inventory also shows unmapped, unexamined and unresolved bytes. A 100% score for a scope says nothing about whole-image coverage or raw identity; `--require` is the separate gate for that.
- **Rows.** By default the report gives counts without instruction rows. `--row-limit` adds up to that many rows of detail.

[Linked comparison reference](linked-comparison.md) · [Adding a MAP and an objects list](../manual/linked-map-and-objects.md) · [Documentation index](../index.md)
