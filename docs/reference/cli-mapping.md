# Mapping commands reference

This page lists the commands that add names, sizes, alignments, roles, references and modules to the mapping, and the read-only commands that analyze code. Argument rules and exit statuses shared by all commands are in the [CLI reference](cli.md). For the desktop equivalents, see [Mapping code and data](../manual/map-code-and-data.md).

Commands that take `--preview` print the plan and write nothing with it. `import-names`, `link-aliases`, `reference-aliases`, `record-sizes`, `literal-names`, `missing-references`, `align` and `generated-roles` save each run as one undoable group; `import-names` also writes a change receipt.

## Fixes applied in bulk and fixes you choose

| Command | Proposals | How to apply |
|---|---|---|
| `import-names`, `link-aliases`, `record-sizes`, `literal-names`, `missing-references` | Proved by the bytes | Run without `--preview`. Every proposal is applied. |
| `align`, `generated-roles` | Suggested or heuristic | Run with `--preview`, review, then apply the chosen proposals with `--contribution` or `--symbol`. An ID without a current proposal refuses. |
| `reference-aliases` | Your rebuilt objects, at places where the comparison aligns both sides | Run without `--preview`. Calls at another offset are listed and left for you. |
| `names-list` | Your CSV file, or the names in the executable | `--preview`, then `--apply`. |
| `create-module`, `move-symbol-owner` | Your rebuilt objects | `--preview`, then `--apply`, which uses the preview's comparison. |

## import-names

```text
diffzilla import-names PROJECT --image EXE --library LIB [--preview]
```

Renames seeded import address table symbols to the linkage names that an i386 import library defines, such as `__imp__GetStdHandle@4` for `__imp__GetStdHandle`, or `__imp__socket@12` for the ordinal placeholder `__imp__WSOCK32_23`.

- **Library formats.** VC6 short-import records, VC5 long-format import objects, also those of Watcom's libraries, and the import definitions of [OMF libraries](diff-command.md#omf-libraries) such as Watcom's `nt.lib`.
- **Matching.** Each import matches by DLL name and by the library's import name or ordinal.
- **DLL names that differ only in case.** An executable can import one DLL under two spellings, such as `USER32.DLL` and `USER32.dll`, from two libraries. If the library's spelling is in the executable, only the imports with that spelling match. Otherwise case is ignored for a COFF library, and nothing matches for an OMF library, because Watcom's linker copies the spelling unchanged.
- **Renames.** A rename needs exactly one proposed name, which no other symbol has. Unmatched, ambiguous, conflicting and current imports are not renamed and are listed. A library that gives an import a blank name, or one with control characters or invalid UTF-8, is refused. Renames do not change symbol IDs.
- **Records.** The library digest becomes a `LIB#import-names` source, with one `import-name` evidence row per rename.
- Run it once per library. The command never links, extracts or executes objects in libraries.

## link-aliases

```text
diffzilla link-aliases PROJECT --image EXE --library LIB (--rebuilt-root DIR | --all) [--preview]
```

Records the [library aliases](mapping-records.md#library-aliases) that a library such as VC6 `OLDNAMES.LIB` declares, such as `_open -> __open`, so that comparison resolves them as the link does ([rules](diff-command.md#library-aliases)).

- **Members.** A COFF or OMF member that defines no external symbol and declares weak externals is an alias member. In an OMF library, a module that gives one place two or more names is one too: Watcom's `clib3r.lib` has `free_` and `_nfree_` at one address. Other members are skipped.
- **Names of one place.** The name that the mapping has becomes the default, and the others become aliases of it. The bytes at the mapped address must be those of the library, apart from fields that the link fills in. At least 4 bytes have to be left to compare, without the fill at the end of the code. Data without bytes, data that is all zeros or only an address, and a function that is a single `ret` prove nothing, so their other names are `unresolved`. Names that the mapping already has at the same address need no alias.
- **Which aliases.** With `--rebuilt-root`, the aliases whose names the `.obj` files under `DIR` use as plain undefined externals. With `--all`, every alias in the library. Exactly one of the two is required.
- **Rows.** One line per alias: `add`, `recorded` (already in the mapping with the same default), `unresolved` (no single external mapping symbol with an address has the default's name, or too few bytes show that the name is the library's), `alias-spelling` (a mapping symbol with the alias's name has an address; rename it to the library's name first) or `conflict` (the mapping has the alias with another default, another module or another member of the library has the member's object path, or, for names of one place, the mapping has them at different addresses or other bytes are there). Only `add` rows change the mapping.
- **Records.** For each member with an alias to add: a module named `ARCHIVE/MEMBER` (lowercase, without extensions) with origin `library` and no contributions, a `library-module-v1` record, and one module-scoped `weak-external-v1` record per alias. The archive becomes a source `LIB (one record per byte)`; record numbers are byte positions in the archive.
- **One change.** Everything is saved as one undoable group. IDs come from the image, the library digest and the member, so a second run adds nothing and prints `Nothing to add`.
- The command never links, extracts or executes objects in libraries. Package comparisons do not use library aliases yet.

## reference-aliases

```text
diffzilla reference-aliases PROJECT --image EXE [--rebuilt-root DIR] [--module ID_OR_NAME] [--replace] [--preview] [--json]
```

Records on each relocation the [library alias](mapping-records.md#library-aliases) that your object uses at the same place. The original image shows only where a call goes, `__stricmp`, and not that the source called `stricmp`. Your object still has the name `_stricmp`. Run [`link-aliases`](#link-aliases) first, because only aliases in the mapping can be recorded.

- **Which relocations.** Accepted relocations whose target is at the address of an alias's default. `--module` limits them to one module.
- **Objects.** `--rebuilt-root` replaces the objects folder of `diff.toml`. A relocation in a module without an object is counted and skipped.
- **When an alias is set.** The function pairs with one definition in its module's object, the comparison is complete and aligns the two instructions, and both fields are at the same offset. The relocation kind, addend and target agree, and the original's bytes point at that target. Each call is judged on its own, so a function that differs elsewhere, or that uses both names, is no obstacle.

| Status | Meaning |
|---|---|
| `set` | Your object uses the alias. It is recorded. |
| `recorded` | The relocation has that alias already. |
| `own-name` | Your object uses the target's own name, and no alias is recorded. |
| `differs` | The relocation has an alias, and your object uses another one or the target's own name. Only `--replace` changes it. |
| `suggested` | Your object uses the alias, but at another offset. It is never recorded. Check the call, then set the alias with an [edit request](edit-requests.md). |
| `skipped` | Nothing can be said, with the reason: for example no object, no aligned instruction, a weak reference, or a fold choice that decides the name. |

- **Names that your objects define.** When an object of the build defines `_stricmp` itself, the link does not use the library's alias, and those relocations are skipped. If an object cannot be read, this cannot be checked: the command lists it, changes nothing and exits with 1.
- **One change.** Everything is saved as one undoable group. A second run finds only `recorded` rows.
- `--json` prints every relocation with its IDs, both offsets, both names, status and reason, and the ID of the saved change.

## names-list

```text
diffzilla names-list PROJECT --image EXE --file NAMES.csv|EXE (--preview | --apply [--confirm-uncalled-functions]) [--rename-ticked] [--format text|json]
```

Adds names for addresses in the original from a CSV file, or from the debug information that Watcom's linker left in the original.

### File format

A row is `address,name[,size][,kind]`. With a header it can also have `binding` and `second_name_of`.

| Column | Rule |
|---|---|
| `address` | A virtual address in hex, `0x` optional. Not an RVA. |
| `name` | The linkage name, copied as written. Quote a name that has commas. A name cannot contain a line break. |
| `size` | Decimal or `0x` hex. Stored for data only; a size on a function row is ignored with a note. |
| `kind` | `function` or `data`. Without it, a row in an executable section is a function and any other row is data. |
| `binding` | `external` or `local`, for a static. Without it, a new symbol is external and the binding of a mapped one does not change. |
| `second_name_of` | The name at the same address that this row adds a second name to. That name is in the mapping or on another row of the file. |

- **Header.** An optional header gives the columns in any order. Other columns are ignored with a note.
- **Skipped lines.** Blank lines and lines that start with `#`.
- **Encoding.** UTF-8 text with LF or CRLF line ends.
- **Identical rows** are read once.

Optional header columns `identity_grade,identity_basis,extent_grade,extent_basis,extent_size` apply evidence grades to matched symbols. Use `attested` or `inferred` with a basis, or `clear` with an empty basis. An empty grade and basis leave the axis alone. With no stored symbol size, `extent_size` gives the extent assertion from the row's VA. The column writes no symbol size. Exact matches can apply grades without renaming. A row that would cover a claim is skipped and points to `split-claim`.

### Watcom debug information

`--file` can also be the original itself, when Watcom's linker wrote it with debug information. Each symbol in that information is a row, and its number there, from 1, is the line.

| Fact | Rule |
|---|---|
| Formats | Version 3.0 of Watcom's format, as WLINK 10.x writes it, and the DWARF 2 that WLINK 11 writes when the objects have no DWARF. DWARF from a compiler, overlays and DOS executables are refused. |
| Name | The linkage name, as in the objects. |
| Kind | The linker's mark for code. Its mark for data counts only outside executable sections, because WLINK also puts it on the jumps to imported functions. Any other symbol follows the rule for a row with no `kind`. The linker marks everything in a code segment as code, so a table there, such as a string table, becomes a function. |
| Binding | `local` for a symbol that the linker marks as a static. Any other row has no `binding`. |
| Size | None. The information has no sizes. |
| Executable | The names must be in the original of the mapping. Names from another executable are refused. |

Names that share an address are true aliases here: library functions such as `free_` and `strdup_` have more than one name. They are all skipped, as in any names list. Add the ones you want as a [second linkage name](../manual/map-code-and-data.md#give-an-address-a-second-linkage-name). For a library function, add one name and let [link-aliases](#link-aliases) record the others.

A row with `binding` for a symbol in the mapping changes its binding only when no module owns it and it is the only symbol at its address. Otherwise the row is skipped.

A symbol is added as a static, or becomes one, only when the relocations that lead to its address are all in one module. In a file of name proposals, that module has to have the object that defines the static. Otherwise only that row is skipped. Until the static has a module of its own, [Export](../manual/project-exporting.md) writes it as an undefined external symbol. **Create module** gives it its module.

In a project with a Watcom compiler, several symbols can have the name `W?.fn_init$n()v`, because every object with static objects to construct has a function of that name. A file of name proposals can add one for each object. Every such row needs `binding` with `local` and an `object`, and one object can have only one. In any other list, that name can be there once, like every other name.

A second name gets the allocation, kind, size and lead of the first. It is skipped when either name is a static, when the first name is not added, or in a COMDAT allocation, which has one external symbol.

A symbol with no name, with a name that is not printable text, or in no section of the executable is skipped with its reason. Module names, source paths, types and line numbers are not imported.

### Options

| Option | Effect |
|---|---|
| `--preview` | Writes nothing. Prints the counts (to add, already in the mapping, sizes to add, bindings to change, skipped), the warnings, and every skipped row with its line and reason. Rows include the reviewed grade edits and assertions. |
| `--apply` | Adds the names and missing data sizes as one saved change, and prints its change ID. Accepted relocations whose destination is a newly named address are pointed at the new symbol in the same change. In a project with a Watcom compiler, the change also records the [jump tables in front of functions](#jump-tables-in-front-of-functions) that the names prove. |
| `--confirm-uncalled-functions` | Applies a list that looks like it is for another executable (see below). |
| `--rename-ticked` | For the file that `diff --mode image --name-proposals NEW_FILE` writes. Rows whose `ticked` column is 0 are always skipped. With this option, a ticked row can also rename a symbol that has another name at that address. `diff` never ticks such a row, so set its `ticked` to 1 first. |
| `--format json` | Prints schema `diffzilla.names-list` version 4: the file and its SHA-256, the image base, the plan digest, `needs_confirmation`, the warnings, the counts, whether the change was applied and its change ID, and one row per line with its outcome (`add`, `rename`, `unchanged`, `add_size`, `set_binding`, `grade` or `skip`) and reason. If there are jump tables to record, `leads` gives each function's address and lead, and a `reason` if it cannot be recorded. |

### Skipped rows and refusals

A row is skipped when:

- its address is outside the original or in no section;
- a `function` row is in a section that is not executable;
- its address already has another name, or its name is used at another address. To add a second linkage name, give the first in `second_name_of`;
- it lies inside a symbol that has a size, or on the jump tables in front of a function;
- two rows give the same address, or one name at two addresses;
- a data size runs past its section or covers another symbol.

| Case | Result |
|---|---|
| No readable row | Refused with status 1. |
| At least 20 function rows, and fewer than one in five of those addresses are called, stored or exported anywhere in the original | The list may be for another executable. `--apply` writes nothing and returns 3 unless `--confirm-uncalled-functions` is given. |

## record-sizes

```text
diffzilla record-sizes PROJECT --image EXE [--module NAME_OR_ID] [--preview]
```

Sets the size of unsized MSVC RTTI records whose size the project's `msvc5` or `msvc6` toolchain profile fixes, using the confirmed name grammar.

| Record | Size |
|---|---|
| `??_R1` base class descriptor | 24 bytes |
| `??_R3` class hierarchy descriptor | 16 bytes |
| `??_R4` complete object locator | 20 bytes |

- **Conditions.** A size is set only when the record fits its allocation, ends before the next symbol, and no captured (saved) reference crosses its end.
- **Declared sizes** are reported as current or conflicting and never changed. A refused record reports its reason.
- **Never guessed:** `??_R0`, `??_R2` and vtable lengths.
- **Records.** Each size gets a `record-size` evidence row under an `IMAGE#record-sizes` source.
- **Storage proofs.** The command refuses a size that makes a [storage proof](storage-proofs.md#checks-and-refreshes) stale, and lists the records to size with an edit request first.
- Without an `msvc5` or `msvc6` toolchain the command refuses.

## align

```text
diffzilla align PROJECT --image EXE [--module NAME_OR_ID] [--rebuilt-root DIRECTORY] (--preview | --contribution ID[,ID...])
```

Records contribution alignments from what the image shows. These fixes are suggested or heuristic, so they are never applied in bulk.

- **Upper bound.** The largest power of two that divides the start.
- **Lower bound.** Unowned bytes directly before the contribution that are fill (zeros, `int3`, or filler instructions with no effect, such as `mov eax, eax` or `lea esi, [esi+0]`) set it to the smallest power of two greater than their length.
- **Fill contributions.** A contribution directly before those bytes counts as fill too when it has no symbol and contains nothing else; the report shows that length as `fill N`. It is left out when it would push the lower bound past the upper, because it may then be real data.
- **When an alignment is set.** An unknown alignment is set when that interval is a single value, or when the rebuilt section that defines the contribution's first symbol declares an alignment inside it. The rebuilt section is found through `--rebuilt-root` and the module object paths. A wider interval is only reported.
- **Unexplained bytes.** Fill too long for any alignment, or bytes that are not fill, are reported as unexplained: they may be code or data, never padding.
- **Declared alignments** are reported as current or conflicting and never changed.
- **Proof-bound.** Stored proofs (data views, source classifications, switch and comparison storage) include their allocations' alignment in their digest, so such proposals are reported as proof-bound and left for a deliberate new proof.
- **Records.** Each alignment gets an `alignment` evidence row under an `IMAGE#alignment` source.

## literal-names

```text
diffzilla literal-names PROJECT --image EXE [--module NAME_OR_ID] [--preview]
diffzilla literal-names PROJECT --image EXE --symbol ID [--wide] [--preview]
```

Without `--symbol`, it checks every data symbol with a reserved literal name against the original bytes it describes:

- `__real@` value names, in the name's own encoding: VC6 extended (`__real@8@3fffa000000000000000`) or raw bits (`__real@3ff4000000000000`). A name is current when its value is the stored bytes. A VC6 name with bits below the stored width, such as `__real@4@3ff583126e978d4fe000`, is current when its value rounded to the stored width is the stored bytes: VC6 emits such names, so it is not renamed to the exact spelling.
- `??_C@_0` (narrow) and `??_C@_1` (wide) string literal names, the VC5/VC6 string literal name of the symbol's bytes. Only for projects whose compiler profile is msvc5 or msvc6. For any other profile, or none, the report says string literal names are not supported for this compiler and checks none.

- **Fix.** A name that disagrees with the bytes is replaced by the computed name, with a `literal-name` evidence row. The bytes prove this fix, so it applies in bulk.
- **Refused** for a project whose compiler profile is watcom10.5 or watcom10.6: both kinds of name are Microsoft's.
- **Left unchanged and reported:** storage without file bytes, a reference field inside the value, a width or length that differs from the mapped size, and a computed name that another symbol already has. A string literal without a size is not checked; the report gives one count for those.

With `--symbol ID`, it renames one data symbol to the string literal name of its original bytes. Add `--wide` for UTF-16 text. The length is the symbol's size. Without a size, the text runs through the first terminator (a zero byte, or a zero word for wide text), and the size is recorded too. When that size runs past the allocation's end, the allocation grows over free bytes in the same undo step, under the rule of the edit request's [`grow` key](edit-requests.md#symbol-checks). It refuses with the reason, and exit status 1, when the profile is not msvc5 or msvc6, the bytes are not in the file, there is no terminator, a reference field lies inside, another symbol has the name, or the bytes after the allocation are not free. Binding and other fields are not changed. `--module` and `--symbol` can't be combined.

The name is `??_C@_`, `0` for narrow or `1` for wide text, the length in bytes including the terminator, a checksum of every byte, up to 32 bytes (narrow) or 20 UTF-16 code units (wide), and `@`.

## missing-references

```text
diffzilla missing-references PROJECT --image EXE --symbol ID [--rebuilt-object OBJ | --rebuilt-root DIR] [--preview]
```

Adds the references one symbol lacks, where the original's bytes and your object agree on them. It compares the symbol with your object as image mode does. The object is `--rebuilt-object`, or the unit's object path under `--rebuilt-root` or the configured rebuilt root. Where the sizes agree and the bytes agree outside every relocated field, each field your object relocates and the mapping has no reference for is read from the original's bytes. These are the [observed references](diff-command.md#image-mode-results).

- **Added.** The original's bytes point exactly at the symbol or allocation your relocation points at through the mapping, with the same addend. The new reference has your relocation's kind, target and addend, and is accepted.
- **Left out, with the reason:** your object has no relocation there, or one of another kind; your relocation is weak, a fixed value, or points at a folded function or at a name the mapping does not have once; the bytes point somewhere else or with another addend; your relocation points at a static of another module, or at a static of your object that the mapping does not have in this module; the field lies outside the symbol's allocation; or the mapping already has a reference in those bytes.
- **Refused,** with exit status 1: the symbol has no allocation, or it is a copy in a fold group.

The report gives each reference to add as `add +OFFSET KIND -> TARGET`, each one left out as `left out +OFFSET: REASON`, and the two counts. Without `--preview`, all of them are added as one undoable group. Nothing else changes, and no other symbol is checked. **Mapping > Add the missing references…** on the Symbol page does the same for the open symbol.

## generated-roles

```text
diffzilla generated-roles PROJECT [--export-naming] [--module NAME_OR_ID] [--image EXE --rebuilt-root DIRECTORY] (--preview | --symbol ID[,ID...])
```

Proposes a [generated symbol role](mapping-records.md#generated-symbol-roles) for compiler-generated symbols. These fixes are suggested, so they are never applied in bulk: record the chosen ones with `--symbol`. Each role gets a `generated-role-v1` record under an `IMAGE#generated-roles` source. Symbols that already have a role are reported as recorded or conflicting and never changed. To record other roles, use the [`generated-role`](edit-requests.md#generated-symbol-roles) edit request.

The command refuses a project whose compiler profile is watcom10.5 or watcom10.6, because it reads the names and the initializer table of Microsoft compilers.

### Roles from names

Each symbol whose raw name has a recognized compiler spelling under the project toolchain gets a proposal. Names are never demangled.

| Spelling | Role |
|---|---|
| `$SG…`, `??_C@…` | String literal |
| `__real@…` | Float literal |
| `??__E`, `??__F` | Initializer, terminator |
| Static local and guard spellings | Static local, static guard |
| EH table and funclet spellings | EH data, EH funclet |

- **Owners.** A role that needs an owner gets one only when exactly one symbol of the owner kind is spelled in the name, such as `?f@@YAXXZ` in `__ehfuncinfo$?f@@YAXXZ`, or the variable `?v@@3HA` for `??__Ev@@YAXXZ`. Otherwise the proposal is reported as needing an owner.

### Roles from the initializer table

The command reads the C++ dynamic-initializer table between `___xc_a` and `___xc_z`, the slots that `_cinit` runs.

- **Initializer.** Each accepted reference from a slot to a function proposes that function as an initializer, whatever its name. Its owner is the one variable that its accepted references address.
- **Helpers.** Direct calls within the module are followed two levels deep, because a VC5 or VC6 slot function often only calls the helpers that construct the variable. An unsized function ends at the next symbol of its allocation.
- **Not candidates:** string literals, float literals and import slots.
- **Several variables.** If more than one is left, the one addressed immediately before a `??0` constructor call owns the initializer.
- **Terminator.** A function that the initializer addresses while it also calls `_atexit` or `__onexit` is proposed as the terminator of the same variable.
- This also gives a `_$E` initializer, whose name spells no variable, its owner.

### Roles from saved pairs

Saved manual pairs (`diff/pairs.csv`) are read too.

- A mapped symbol whose own name spells nothing generated takes the role of the rebuilt name it is paired with, such as `data_4000` paired with `??_C@_03ABC@x?$AA@`.
- An owner that the rebuilt name spells may be a mapped symbol paired with that name.
- Under the `msvc5` profile, a pair with a numbered `$T` temporary proposes a float literal for 4- or 8-byte data, because VC5 uses that spelling for its float literals.
- A mapped symbol with a decorated source name (`?name@@...`) is not proposed as a literal; the pair is reported as conflicting.

### Pairs by content

With `--image` and `--rebuilt-root`, literals also pair by content, for mappings without saved pairs.

- **Objects.** Each comparison unit's object is read from the rebuilt root, at the unit's object path or the one that `diff.toml` sets.
- **Match.** A rebuilt `??_C@` or `$SG` string, a `__real@` constant, or under `msvc5` a 4- or 8-byte `$T` temporary, pairs with a mapped data symbol of the unit's module when their original and rebuilt bytes agree, allowing a zero tail on either side, and each is the other's only match.
- **Candidates.** Only symbols with a known size and no saved pair, whose names are not decorated and spell nothing generated.
- **Use.** Role proposals and `--export-naming` read a content pair like a saved one. It is reported as `content matches rebuilt NAME` and is not saved.
- **Output.** First the counts of content pairs and ambiguous matches, and each unit whose object is missing or unreadable.

### Export naming

`--export-naming` reviews how each symbol with a recorded role is exported, so that a [mixed relink](../manual/project-exporting.md) merges it with the compiler's copy. Like role recording, it applies only the symbols given with `--symbol`.

- **Name.** A saved manual pair whose rebuilt spelling has the same role, and is not a per-object numbered name, proposes that spelling as the name. A spelling that another symbol already has, or two such pairs, refuses.
- **Binding.** The resulting spelling then proposes the compiler's binding. The numbered `$SG`, `$T` and `_$E` names become local, which refuses while a reference from another module targets the symbol. A `??_C@` string literal becomes external.
- **COMDAT.** A `??_C@` literal's allocation is proposed as COMDAT when the literal starts it and is its only external symbol. BSS, or a shared or offset allocation, is reported instead.
- Nothing else changes.

A preview prints one line for each proposal or refusal:

```text
proposed text data_4000 string-literal rename ??_C@_03ABC@x?$AA@ comdat c
proposed sg $SG77 string-literal binding local
refused sg2 $SG78 string-literal: a local $SG78 cannot be referenced from module m2
```

## sweep

```text
diffzilla sweep PROJECT --image EXE --rva ADDRESS [--to-boundary]
```

Decodes forward from an RVA and prints the extent it proposes, the number of instructions and why it stopped: an unconditional transfer, padding, an invalid encoding, the end of file backing, a mapping boundary, the decode budget or, in a project with a Watcom compiler, a jump table in front of a function. It reads the executable and writes nothing.

- **`--to-boundary`** runs past a return to the next boundary.
- This linear API is compatible with the service and RPC sweep methods. [Listing](../development/analysis.md) defines what a sweep stops at.

## discover-function

```text
diffzilla discover-function PROJECT --image EXE --rva ADDRESS
```

Reports what a function at an address reaches. It writes no project records and accepts no references.

- **Output:** reachable instruction spans, a primary storage interval, confirmed and tentative DWORD tables, call records, shared and detached targets, exits, uncertainty and resource limits.
- **Ownership.** It follows branches and table cases. Ordinary callees are left outside the function.
- **Boundaries.** Proposals for unowned code stop at neighbouring function entries, and at allocation, logical section, PE section and file-backing boundaries. An existing code allocation is a hard storage limit; an optional symbol size does not shrink it.
- **Review needed** for unknown gaps and unsupported dispatches.
- The desktop app uses the same discovery and a separate atomic API for promoting a reviewed result. The service and RPC schemas do not change.

## scan

```text
diffzilla scan PROJECT --image EXE (--module NAME_OR_ID | --contribution ID | --rva START --end END | --all) [--preview]
```

Proposes references from the decoded operands and stored data words of one scope: a module, one allocation (`--contribution`), or an address range (`--rva START --end END`), or the allocations in all executable sections of the original (`--all`).

- **Scope.** Exactly one is required. No scope, or two, returns 1. A missing or malformed range endpoint returns 2.
- **Output.** How many candidates it added and how many were left unbound; the unchanged, updated, withdrawn, differing, unproposed, skipped and unmapped counts; then the same file and entity plan as `edit`.
- **What `--all` leaves out.** An allocation whose code is too long or too complex to analyse to the end is left as it is, and so is one whose new relocations would put a stored proof out of date. Each has a line that starts with `left out:`, the rest is saved, and the exit status is 3. With another scope, such an allocation stops the command.
- **Saved candidates** are `accepted` references with their records ([discovered references](project-format.md#discovered-references)). A candidate without a binding has an empty target and blocks its module's export until `edit` binds it or strikes it out.
- **Numbers.** In a project with a Watcom compiler, a scan does not record an operand that looks like an address if the original has no base relocation for it. It is most likely a number. The notes give the total and the places. This needs an original whose base relocations list at least one address.
- [Listing](../development/analysis.md) defines what the analyzer proposes and what a repeated scan does.

## switch-storage

```text
diffzilla switch-storage PROJECT --image EXE --owner ID --file JSON
  (--preview | --apply --evidence ID --source ID --record N) [--format text|json | --json]
```

Preview a reviewed strict v2 switch relation and save it as one undoable change. The owner is the function ID. Coordinates in the descriptor are RVAs. See [v2 detail and proof limits](storage-proofs.md#reviewed-function-owned-switch-storage).

| Option | Meaning |
|---|---|
| `--preview` | Read `detail` as a JSON string with an empty `dependency_digest`. The file may include up to 1,023 `prerequisite_operations` in the [MCP operation format](mcp-reviews.md#preview-arguments). Preview checks a private copy of the mapping. |
| `--format json`, `--json` | Print a JSON document. A ready preview includes the canonical `detail`, its digest and the prerequisite operations. A refused preview includes `refusals` and exits with status 1. The default is text. |
| `--apply` | Read the ready JSON preview from `--file`. Apply its prerequisites and replay proof against the current mapping and image. A stale digest or refused proof saves nothing. |
| `--evidence ID --source ID --record N` | Set the evidence ID, provenance source and record number. The source can already exist or be added by a prerequisite. An existing evidence ID can be updated when it is a strict v2 proof for this owner. |

Each pointer slot comes from the accepted DIR32 records in the mapping. The JSON descriptor does not list the slot IDs.

## replicated

```text
diffzilla replicated PROJECT [--image EXE] [--group ID_OR_LINKAGE [--adopt ACKNOWLEDGEMENTS | --withdraw] [--preview]]
diffzilla replicated PROJECT --image EXE --refresh [--group ID_OR_LINKAGE] [--preview]
diffzilla replicated PROJECT --image EXE --all [--readopt] [--preview]
```

Lists, reviews and records [replicated-definition](mapping-records.md#replicated-definition-storage-feature) policies.

| Form | Effect |
|---|---|
| No `--group` | Lists each group with its copies, roles, policy (`per-unit` or `single`) and whether a policy is recorded. With `--image`, a recorded policy that no longer matches its review is listed as stale, with the reason; it is not applied until reviewed again. |
| `--group` with `--image` | Prints the review of one group. With `--preview`, also the records that adoption would write. Says whether a recorded policy is current or stale. |
| `--adopt ACKNOWLEDGEMENTS` | Records the reviewed policy. The list is comma-separated from `address-identity`, `initialization`, `destruction` and `runtime-scope`. When the recorded policy already matches the review, nothing is written. |
| `--withdraw` | Removes the group's policy records and their sources. Does not need `--image`. |
| `--refresh` | Rewrites the fingerprints of recorded policies that are current under the first-generation form, so that a later rename does not make them stale. Policies that are stale are refused and listed with the reason. No row moves in the reports. The change is one undoable edit. With `--group`, only that group. |
| `--all` | Lists every group with its state: current, no policy recorded, or stale with the reason. For each stale one it also says what re-adoption would do: re-adopt it in a given pass and after which groups, wait for a group it reads, or leave it stale because its review is refused, with the refusal. Under each group that would be re-adopted come the number of rows that can move and the first 20 of them; `--group` with `--preview` lists them all. Writes nothing. |
| `--all --readopt` | Re-adopts each stale recorded policy whose review passes again, as one undoable edit, and prints the same list. See [Re-adopting stale policies](#re-adopting-stale-policies). |

- `--adopt` and `--withdraw` need `--group`, and cannot be given together. A review needs `--image`.
- With `--preview`, `--adopt`, `--withdraw` and `--refresh` write nothing.
- `--refresh` cannot be given with `--adopt` or `--withdraw`. It fails when no policy can be refreshed because the ones it finds are stale.
- A stale policy is listed with the kind of fact that changed. When this machine saved the values the policy was reviewed with, the old and new values follow, a few for each kind.
- `--all` cannot be given with `--group`, `--adopt`, `--withdraw` or `--refresh`. `--readopt` needs `--all`. With `--preview`, `--all --readopt` writes nothing.
- When `--adopt` is refused because a selected role comparison differs while the group reads another group that has no current single policy, the refusal says which group to adopt first, for example `adopt group ?ONE_RAD@@3MB first`.

### Re-adopting stale policies

A real change, such as a new module that includes the header or a module split, can make every recorded policy stale at once. Groups that read each other then need adopting in order: a group whose initializers read `ONE_RAD` compares equal only once `ONE_RAD` is adopted again.

`--all --readopt` does that in one step, for groups that already have a recorded policy:

1. Each stale group is reviewed again the way `--group --adopt` reviews it, with the recorded home, policy, acknowledgements and alias placements. A group whose home changed is refused.
2. Each review that passes is adopted in memory. A pass goes through every group still stale, on the project with the adoptions so far.
3. Passes repeat until one adopts nothing. A group is therefore adopted after the groups it reads, and no order needs to be given.
4. The adoptions become one undoable edit, written by Save. Groups that still fail are listed with the reason and left stale.

A stale group can also match its recorded policy again once the groups it reads are adopted. It is listed as `current again` with nothing to write, and the summary line counts it apart from the re-adopted groups and the groups left stale, for example `Would re-adopt 1 of 2 stale recorded policies in 2 passes; 1 current again with nothing to write; 0 left stale`. When no stale group needs an adoption but some are current again, the summary starts with `Nothing to re-adopt:` and `--readopt` prints `Nothing to save` and succeeds.

A group without a recorded policy is never adopted here: review it and adopt it with `--group`. `--all` alone, or with `--preview`, runs the same passes and writes nothing, so re-adoption gives what the preview listed. The command fails when stale policies exist and none of them passes its review or becomes current again.

In this example, the initializers of `?X@@3NB` read `?Y@@3NB`, and `?Z@@3NB` has no recorded policy:

```text
gx ?X@@3NB: stale (...); would be re-adopted in pass 2, after group ?Y@@3NB
  Rows adopting can move in the unit reports (7):
    ?X@@3NB in Right: omitted, the home in Left is used in its place
    _$E1 in Right: omitted, its initializer runs in Left only
    ...
gy ?Y@@3NB: stale (...); would be re-adopted in pass 1
  Rows adopting can move in the unit reports (3):
    ...
gz ?Z@@3NB: no policy recorded; review it and adopt it on its own
Would re-adopt 2 of 2 stale recorded policies in 2 passes; 0 left stale
```

When `?Y@@3NB` itself fails its review, `?X@@3NB` waits for it:

```text
gx ?X@@3NB: stale (what its initializers compare changed since review; they read group ?Y@@3NB); waiting for group ?Y@@3NB, which has no current single policy; left stale
gy ?Y@@3NB: stale (its copies changed since review: sizes and bytes differ); its review is refused: original payload/geometry or field decisions disagree; left stale
No stale recorded policy passes its review again; 2 left stale
```

## create-module

```text
diffzilla create-module PROJECT --image EXE --rebuilt-root DIR (--object PATH | --all) (--preview [--preview-file NEW_FILE] | --apply [--include-ticked FILE])
```

Writes a module for an object below `--rebuilt-root` into the mapping, and makes it own the object's paired symbols, except COMDATs and names that are not unique. For an object that has a module, it adds what the module does not have yet.

| Option | Effect |
|---|---|
| `--object PATH` | One object. |
| `--all` | Every object. |
| `--preview` | Compares the objects, prints the review as JSON and writes nothing in the mapping. Saves the comparison under `.local/create-module` in the project. |
| `--preview-file NEW_FILE` | Also writes the review to a new file. |
| `--apply` | Uses the objects as the last `--preview` compared them. |
| `--include-ticked FILE` | Applies only the rows whose `ticked` field is true in an edited preview file, for symbols, for the relocations listed under them, and for ranges of constants. |

- **Stale preview.** `--apply` writes nothing and returns 1 when no preview is stored, or when the mapping, the settings (`diff.toml` or `.local/diff.toml`), the project path, the `--rebuilt-root` or the request (`--object`, `--all`) differs from that preview. Preview again.
- **Changed objects.** An object that changed after the preview is left alone, and the rest is applied.
- **Unreadable objects.** An object that can't be read is left out, and stderr gives its path and the reason. The same goes for a library that `library_paths` lists by its own path. The file can define or use the same symbols as your other objects, so only rows that it can't change start ticked: external functions whose bytes and references match completely, and relocations and functions in allocations that the module has already. All other rows, such as variables, statics and constants without a name, start unticked with the code `owner-not-certain`, and the reason gives the file. Rebuild the file or take it out of the folder, or tick the rows that you are sure about. If the file changes after the preview, `--apply` writes nothing, and you preview again. An object that is still being written makes the same rows uncertain. Preview again when it is finished, because `--apply` can't use such a preview.
- **Libraries in a listed folder.** A file that can't be read in a `library_paths` folder makes no row uncertain, unless a library record selects a module of it. The `diff` report notes it as a [skipped library file](diff-command.md).
- **Nothing ticked.** Without `--include-ticked`, an object that has no module yet and no ticked row gets no module. The output lists it under `left_alone` with the code `nothing-ticked`. To add its rows, tick them in a preview file.
- **Statics in several objects.** Such a static is offered for an object only when a function or variable uses it that matches in everything else and that the module owns or gets in the same change. The contents of the static have to match too, and nothing of another object or module can lead to its address. Otherwise its row can't be ticked and says that the static is in several objects. A row with the code `needs-user` has nothing in the same change that uses it, and an `--apply` that ticks only the static is refused.
- **Names that are not UTF-8.** An object that has such a symbol name is left alone with the code `name-not-utf8`. The message shows the name with `\xNN` for the bytes that are not ASCII.

### Constants without a name

In a project with a Watcom compiler, `review_rows` also has a row for each range of constants that no name shows. Its `symbol` is the ID of the new allocation, `start` its RVA, and its `constants` object has these fields:

| Field | Meaning |
|---|---|
| `section`, `offset`, `end` | The range in your object. |
| `size` | The bytes in the original. They differ from `end` minus `offset` only when a constant is another one, or is missing in your object. For a missing one, `offset` and `end` are equal, and the row's `object_name` gives the address and size in the original. |
| `basis` | `references`: code or data of this module leads to the range in the original, or to places on both sides of it, and the bytes are the same. `contents`: only the bytes are the same. `position`: it is between two such places, and the bytes differ. |

Only `references` rows can be ticked by default. The row's `code` says why one is not:

| Code | Meaning |
|---|---|
| `constants-not-referenced` | Only the bytes are the same. The module beside this one can start with the same constant. A text that nothing refers to, behind the last one that something does, always gets this code. |
| `constants-differ` | The bytes differ between two places of this module. |
| `constants-one-reference` | A single constant shows the place. What uses it is not identical, or several other constants of the object are together elsewhere. |
| `constants-pointer` | A pointer in the range leads to something the mapping does not have, to a variable without a name, or to another place than in your object. |
| `constants-used-elsewhere` | Another module leads to these bytes too. |
| `constants-end-unknown` | The bytes differ, and nothing behind them shows where the segment goes on. Can't be ticked. |
| `constants-disorder` | Functions of the object lead to its constants in another order than your object has them. Can't be ticked. |
| `constants-with-a-name` | The mapping has a symbol there. Can't be ticked, except when the symbol is in front of the range and has no size: it can be an array that covers the range. |
| `constants-overlap` | Another module owns bytes there. Can't be ticked. |
| `constants-in-several-objects` | Constants of another object of the comparison can be there. Can't be ticked. |
| `section-unclear` | The range does not fit in one logical section. Can't be ticked. |

When a comparison no longer has an object in memory, its constants are not looked for. The object's `left_alone` list then has an entry with the code `constants-not-loaded`. Preview that object by itself.

Pointers inside a range become relocations, when their targets are in the mapping or in a ticked range. The evidence that `--apply` writes for the module lists its ranges with their `basis`. The relocations of the code get their targets from the next `scan`.

## move-symbol-owner

```text
diffzilla move-symbol-owner PROJECT --image EXE --rebuilt-root DIR --object OBJECT_KEY --symbol SYMBOL (--preview | --apply)
```

Moves the original symbol `--symbol` (a stable ID) to the module of the object `--object` that defines it.

- **`--preview`** prints the result and its warnings as JSON, and saves the comparison under `.local/move-symbol-owner`.
- **Unreadable objects.** When an object, or a library that `library_paths` lists by its own path, can't be read or is still being written, only an external function that matches completely can be moved, because the file can define any other symbol too. A file that can't be read in a `library_paths` folder doesn't matter here. If the file changes after the preview, `--apply` is refused.
- **`--apply`** uses that comparison. It writes nothing when the mapping, the settings, the project path, the `--rebuilt-root`, `--object` or `--symbol` differs from the preview, or when that object changed after it.

## mark-not-in-original and unmark-not-in-original

```text
diffzilla mark-not-in-original PROJECT --object OBJECT_KEY --symbol SYMBOL [--note NOTE]
diffzilla unmark-not-in-original PROJECT --object OBJECT_KEY --symbol SYMBOL
```

`mark-not-in-original` marks a symbol of your object that the original does not have, so it leaves the to-do lists. `unmark-not-in-original` removes the mark. Both save at once.

| Option | Meaning |
|---|---|
| `--object` | The object's `object:` key, or its path. |
| `--symbol` | The symbol's linkage name. |
| `--note NOTE` | A note saved with the mark. |

## symbol-leads

```text
symbol-leads PROJECT --image EXE --preview [--objects DIR]
symbol-leads PROJECT --image EXE --apply --plan FILE
```

Finds vftable locator slots and proposes a 4-byte [lead](mapping-records.md#symbol-lead) for each. In a project with a Watcom compiler, it also proposes a lead for each function that has [jump tables in front of it](#jump-tables-in-front-of-functions).

A mapped `??_7` data symbol is a candidate when the original's 32-bit word 4 bytes before its address is the address of a mapped `??_R4` symbol. In an image with base relocations, the word must also have a HIGHLOW relocation. Otherwise the row is blocked as `missing-image-relocation`. An image with its relocations stripped needs only the word.

| Option | Effect |
|---|---|
| `--preview` | Prints the plan as JSON. Changes nothing. |
| `--objects DIR` | Rebuilt objects to search for a witness. The default is the project's rebuilt root. |
| `--apply --plan FILE` | Applies the rows in the plan's `selected` array as one saved change. |

- **Rows.** Each row shows the symbol, its proposed range, the locator, any COFF witness and any reason it is blocked. Rows with a witness come first.
- **Witness.** A rebuilt object witnesses a row when the `??_7` definition is 4 bytes into its own COMDAT section and a DIR32 relocation at offset 0 targets the same `??_R4` name.
- **Blocked rows.** Reasons are `ambiguous-locator`, `missing-image-relocation`, `missing-size`, `different-lead`, `owner-boundary`, `section-boundary`, `unsupported-storage`, `image-backing`, `overlap` and `reference-conflict`.
- **Operations.** Each row sets the lead. When no matching relocation is recorded at the slot, the row also adds a DIR32 reference to the locator.
- **Apply.** Copy reviewed rows into a `selected` array in the preview JSON. A row without a witness applies only when selected. Apply checks the mapping, the original and each witness again, and refuses the plan if any selected row changed.

### Jump tables in front of functions

With `watcom10.5` or `watcom10.6` as the project's compiler, the original itself proves these rows. Code reached from the function's entry has to jump through the table with a `cs:` prefix. From the table to the entry, every 4 bytes have to be a HIGHLOW relocation to an instruction, without a gap or a name in between. A `switch` that searches for its case with `repne scas` has its case values in front of the table, 1, 2 or 4 bytes each. These belong to the lead too, when the code gives the start of the list and its length, the list ends exactly where the table starts, and the table has one slot more than the list has values. One gap is allowed: up to 12 bytes of the compiler's fill that align the entry to 16, as builds for the 486 have. The lead then includes that fill. So the proof depends on where the mapping's symbols start: add the names first.

- **Rows.** The lead covers all tables of the function and their lists of values. `witness` has the kind `jump-tables` and the start of each table. If there are lists of values, `value_lists` has the `start` and `end` of each.
- **Operations.** The row sets the lead. It also moves each stored relocation to a table from the function before it, with an offset, to the function that has the table.
- **Blocked rows.** `overlap` means that another symbol or a claim covers part of the table, most often because the size of the function before it is too large. `different-lead` means that the function has another lead already. `owner-boundary` and `section-boundary` mean that the table is outside the function's allocation or logical section.
- **`unproven_tables`** lists each jump through a table without this proof, with the reason. A comparison of a function that has such a jump or table in its range is incomplete. An original without relocations is not supported, and neither is a list of values between the code of its function. A table without such a list between the code, as builds without optimization have, needs no lead and is not listed.

[`names-list --apply`](#names-list) records the same leads in the change that adds the names.

[CLI reference](cli.md) · [Project commands](cli-project.md) · [Documentation index](../index.md)
