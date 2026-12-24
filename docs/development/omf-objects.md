# OMF objects and libraries

diffzilla reads flat 32-bit OMF objects wherever it reads COFF objects, so that they can be compared without a conversion step. The reader covers the output of Turbo Assembler and of the Watcom 10.x C and C++ compilers. This page records what is supported, why the reader is split in two, and what is still missing.

The format is described by the *Tool Interface Standard Relocatable Object Module Format 1.1*.

## Structure

An object takes this path:

1. `parse_coff` ([diff_coff.cpp](../../src/diff_coff.cpp)) checks the first byte. `0x80` or `0x82` is an OMF module header; i386 COFF starts with `0x4c`, bigobj with `0x00`. Every caller gets OMF support through this one check.
2. `omf::read_module` ([omf_records.cpp](../../src/omf_records.cpp)) decodes the records. It knows the format and nothing about comparison. It counts every record type and comment class it sees, including those it doesn't decode.
3. `read_omf_object` ([diff_omf.cpp](../../src/diff_omf.cpp)) maps the module onto the `Section`, `Symbol` and `Relocation` model that comparisons read. It refuses, by name, anything the model can't represent.
4. `parse_coff` finishes both formats the same way: incoming addresses, the hash and debug types.

Refusing matters more here than in most parsers. A dropped fixup would compare as a byte difference, and a dropped symbol as an unbuilt function, so a partly read object would give believable wrong scores.

## How a module maps onto the model

| OMF | Model | Notes |
|---|---|---|
| Segment | Section, plus an anchor symbol | The name is used as written, such as `_TEXT`. Class `CODE`, `DATA`, `CONST` or `BSS` sets the storage. |
| Debug segment | Metadata section without relocations | Classes `DEBTYP`, `DEBSYM`, `DEBNAM` and `DWARF`. They can be 16-bit and have 48-bit fixups. No comparison reads them. |
| `LEDATA`, `LIDATA` | `Object::bytes` | OMF scatters and repeats section data, so the sections are rebuilt in memory. `raw_bytes()` and the hash still cover the file as it is on disk. Unwritten bytes read as zero. |
| `COMDAT` | Section of its own, after the segments | See below. |
| `PUBDEF`, `LPUBDEF` | Defined symbol with no size | A local public is static (class 3). A public in a code segment counts as a function. |
| `EXTDEF`, `LEXTDEF`, `CEXTDEF` | Undefined external, or the module's own definition | A local external without a definition in the module is refused. |
| `COMDEF`, `LCOMDEF` | `Location::Common`, with the size as its value | |
| Comments `A8` (weak) and `A9` (lazy) | `Symbol::weak`, class 105 | Search mode 1 (no library search) for weak, 2 (libraries) for lazy. |
| `FIXUPP`, 32-bit offset | DIR32 relocation | |
| `FIXUPP`, 32-bit offset, self-relative | REL32 relocation | Both formats count from the end of the field, so the stored value needs no correction. |
| `LINNUM`, `LINSYM` | `Symbol::source_lines` | Line 0, lines outside a function and lines of an unknown segment are ignored. So are bytes at the end that are too few for an entry. |

**COMDATs.** The section takes its name, class and, unless the record says otherwise, its alignment from the COMDAT's segment. It gets the COMDAT flag and the COFF form of the selection. A long COMDAT continues over several records, and other COMDATs can come between them, so the records are joined by name. Each record has to start where the one before it ended, and any other order is refused. A fixup belongs to the last data record before it, of either kind. A function in a COMDAT has a stated size (`FunctionAuxiliary`), because the record is the whole function. Watcom includes the filler after the function in that size.

**External numbering.** `EXTDEF`, `LEXTDEF`, `CEXTDEF`, `COMDEF` and `LCOMDEF` number into one table, in record order, and fixups and weak comments use that number.

**One name, one symbol.** Watcom also declares externals for a module's own publics and COMDATs, and calls through them. As in a COFF object, such an external is the definition itself, not a second symbol. A definition also takes the place of communal data and of a weak default. Global and local names are kept apart. When a module defines a name twice, a reference to that name has no single meaning, so the object is refused. Without such a reference it is read.

**One place, one name.** When several public names have the same address, a global name is used before a local one, then the first in the file.

**Written twice.** A later data record over the same bytes replaces them. Over a field with a fixup it is refused, because the format doesn't say whether the fixup still applies.

**Frames.** The frame says which base an offset counts from. A Win32 image is one flat space, so `FLAT`, `DGROUP` and the frame of the target all have the same base, and all three are accepted.

**Limits.** The bytes that `LIDATA` expands to count for the whole module, also when records write the same place again, so a small file can't take unlimited time.

Four consequences:

- **Sizes.** Outside COMDATs, OMF records no symbol sizes or types, so a symbol ends at the next public name in its segment. Its extent is `Inferred`, and the comparison reports it as unconfirmed. Storage analysis uses that bound for routines with inline jump tables: if control flow and padding account for every byte up to it, the routine gets a checked layout. A routine without tables is still unconfirmed, because nothing shows that the next public really is its end.
- **Alignment.** An assembler's `ALIGN` between instructions decodes as code in the image too, so only a gap right before inline data counts as storage. Otherwise those bytes would be rows on one side only.
- **Section offsets.** `Section::raw_offset` indexes the rebuilt sections and isn't a file offset. `Object::sections_in_file()` is false, and mask bindings don't offer file offsets for these objects.
- **Field contents.** Each relocated field is rewritten to contain the relocation's addend, as a COFF assembler would have written it, so later code reads both formats the same way.

## Segment references

Most fixups in assembler output refer to a segment and an offset, not a symbol. A comparison matches names, and the image side has names, so `_DATA+4` would read as a difference from `_dwDiffTable`.

The reader therefore looks in the same module for the last public name at or below that offset, and uses that name and the remaining offset as the target. If no public name qualifies, or the offset is past the end of the segment, the reference still points at the segment's anchor symbol.

The original place is never lost: the target symbol's section, and its value plus the addend, are the segment and offset that the fixup had.

This doesn't prove identity between files. It only reads the module's own statement of what lies at an offset, in the same way a linker does.

## Jump tables in front of functions

Watcom puts a function's jump tables in front of the function, without a name. By the rule above, a reference to such a table would read as the function before it plus an offset, and the table would be the end of that function.

An OMF object doesn't say which compiler wrote it, and a Microsoft project can have assembler objects in the same format. So the project's compiler decides: `parse_coff` takes it through `Limits::jump_tables`, and `object_for` reads an open object again for another compiler. With `watcom10.5` or `watcom10.6`, [table_leads.cpp](../../src/table_leads.cpp) looks for each table:

1. Code reached from the function's entry has `jmp cs:[register*4+table]` or `jmp cs:[register+table]`, or it searches a list of values first, as below. Jumps and the slots of proven tables are followed, also into other functions.
2. From the table to the entry, every 4 bytes are one address of an instruction in the same section, or of a place in a function of another section. In an exported package each function has its own section, and Watcom lets the cases of two functions share their end. There is no name and no decoded code in between, and only one kind of gap: fewer than 16 bytes of the compiler's fill in front of an entry at a multiple of 16. Builds with `-4r` have it.

Unless it optimizes for time (`-ot`), Watcom turns some `switch` statements with many scattered values into a search. In builds with 10.5 and 10.6 this began at 28 values, and `-os` does it for shorter lists too. The compiler writes the case values, last one first, then the table, then the function:

| Values | Code | Slot for no value |
|---|---|---|
| Bytes, words | `mov ecx,N`, `mov edi,list`, `repne scasb` or `scasw`, `jmp cs:[ecx*4+table]` | The first |
| Dwords | `mov ecx,N`, `mov edi,list`, `repne scasd`, `jmp cs:[edi+(N-2)*4]` | The last |

`N` is one more than the number of values, so the search also ends when it finds none. The jump after a dword search has no address of its own: `edi` is past the value found, and the slot is a fixed distance after it. [value_search.cpp](../../src/value_search.cpp) proves the list for objects, for the original and for code analysis:

- The register of the jump comes from the `repne scas` directly before it, without a jump into the instructions in between.
- `ecx` is a number and `edi` an address when the search starts, and nothing else writes them after that. There is no interrupt or `popfd` in between, because those can change registers or the direction.
- The list starts at the address in `edi` and has `N-1` values. It ends exactly where the table starts. For dwords, the distance in the jump has to be `(N-2)*4`.
- The table has `N` slots. Every other jump through the table that searches uses the same list.
- No name, address or code is in the list, and the function has no `std`, which would turn the search around.

The list then belongs to the lead, and its bytes are data rows, so another value, order or count is a difference. If a step fails, the table isn't proven, and the reason says which step. The list of an inner `switch` is between the table of the outer one and its own, so a lead can have several lists. In builds with `-od` the list is between the code of the function. That isn't supported.

All functions of a section share one limit on the work, about four steps for each byte of the section. A table that the limit cuts off is not proven.

Watcom functions share code, so a slot or a jump can lead into the middle of another function. It compares by that function and the offset in it. In an original without a size for that function, the address belongs to it if no other name is in between. A jump with an 8-bit distance has no field for a reference. It compares by [the nearest symbol before its destination](../reference/comparison-evidence.md).

Such a table is the function's [lead](../reference/mapping-records.md#symbol-lead). The function before it ends where the table starts, references to the table are changed to the function with a negative offset, and the slots are data rows.

Builds with `-od` or `-d2` put a table between the code of its function, which jumps over it. Such a table needs no lead. It counts as proven when code of the function comes directly after it and every slot leads into the function.

Watcom 10.5 and 10.6 put the tables of an inline or template function in a COMDAT of their own, `.PREFIX_DATA.` and the function's name. The linker places it after the function, at the next multiple of 16. diffzilla recognizes the name, and the function's comparison is incomplete.

A table in front of its function in the same COMDAT, and any other table without this proof make the comparison of the functions next to it incomplete, with the reason.

## Constants without a name

A string or a floating-point constant is an offset in `CONST`, without a public name. The offset says nothing about the original, because a string of another length moves everything after it. [diff_unnamed_data.cpp](../../src/diff_unnamed_data.cpp) finds the original's addresses that have the same contents, and the comparison then accepts the pair. [Constants without a name](../reference/comparison-evidence.md) gives the rule.

Equal contents alone are weak evidence for a short constant. So `disordered_items` also checks that the constants of a section go up in the original as they do in the object. The comparison checks one function, and the image report checks all matching functions of an object together.

## Not supported yet

Each of these refuses the object with a message naming the feature. The record reader already reports all of them.

| Feature | Refused as | What supporting it takes |
|---|---|---|
| Other fixup sizes | `fixups other than 32-bit offsets` | Needs a real use. Some modules of Watcom's C library have 48-bit far pointers. The model has no 16-bit or segment-base expressions that compare. |
| Other frames | `fixups framed by group NAME`, `fixups without a FLAT frame` | Needs a real use in 32-bit code. |
| Fixups targeting a group | `fixups that target a group` | Resolve the group to its base. |
| Fixups on `LIDATA` | `fixups on repeated data` | Apply the fixup once per iteration. |
| Data over a relocated field | `data written again over a field with a fixup` | Needs a real use. |
| `COMDAT` with repeated data or without a segment | By name | Add on demand. |
| Other segment classes | `segment class NAME` | Needs a real use. `CODE`, `DATA`, `BEGDATA`, `CONST`, `BSS`, `STACK` and the debug classes are read. |
| Publics in a fixed frame other than 0 | `public symbols in fixed frame N` | Frame 0 gives a name to a number, such as Watcom's `_fltused_`, and is read as an absolute symbol. Another frame has no meaning in a flat image. |
| 16-bit modules and segments | `this is a 16-bit module`, `16-bit segments` | Out of scope while the tool only reads PE32 images. |
| Easy OMF-386 | `Easy OMF-386 modules` | An older 32-bit form that puts 32-bit fields in the 16-bit record types. Watcom's `emu387.lib` uses it. |
| Recording a weak external in the mapping | `Weak externals of an OMF object cannot be recorded` | The mapping cites a COFF record number. Comparisons don't need this. |
| `BAKPAT`, `NBKPAT`, `ALIAS`, `VERNUM`, `VENDEXT`, other types | By name or number | Add on demand. |
| Extension comments (`A0`) other than exports | `OMF extension comments` | Import definitions are read by the [library reader](#libraries). |

Other comment classes are read but not used, because they can't change a comparison. That includes Watcom's linker directives (`FE`), exports, debug notes and Borland's dependency list.

## Libraries

`parse_archive` ([diff_archive.cpp](../../src/diff_archive.cpp)) accepts OMF libraries as well as COFF archives, and returns the same `Archive`. A library starts with `F0`. A PowerPC COFF object starts with `F0 01`, which can't be a library, because no page size gives a header of that length.

| Part | Contents | Use |
|---|---|---|
| Header, `F0` | Dictionary offset, number of dictionary blocks, flags | The record fills one page, so its length gives the page size: a power of two from 16 to 32,768. |
| Modules | Each starts on a page boundary | The records are followed to the module's end record. Filler up to the next page isn't part of the member. |
| End, `F1` | Filler | Required. |
| Dictionary | Hash blocks of 512 bytes that map names to pages | Must be inside the file and after the modules. Its contents aren't read. |

Both readers share [omf_cursor.hpp](../../src/omf_cursor.hpp), which frames records and decodes the ones that define names. [omf_library.cpp](../../src/omf_library.cpp) finds the modules without decoding them, so a module that the object reader refuses doesn't affect the others. `Archive::object` reads one module and puts its name in front of the error. A record length that goes past the modules, or a module without an end record, refuses the whole library, because nothing shows where the next module starts.

**The dictionary is not an index of definitions.** Library managers leave out a name that a second module defines, such as a C++ inline function. In 79 of 200 different Watcom libraries, 1 to 14% of names were missing in this way. `Archive::defining_members` therefore reads the public names, COMDATs, communal data and aliases of every module. That takes one pass, like the search of a COFF linker member.

**Names.** The only name is in the module header (`THEADR`). Watcom's own libraries have bare names (`sprintf`), and other libraries have the path of the source file. Names can repeat. A module without a usable name is `unnamed@OFFSET`.

**Import definitions.** A module with one `A0` comment of subtype 1 and no segments, names or COMDATs of its own is an import record (`ShortImport::omf`). It gives the linkage name, the DLL, and the import name or ordinal, but no machine, hint or type. `import-names` compares the DLL name exactly: `wlink` copies it from the library, so one executable can have `USER32.DLL` and `USER32.dll` from two libraries. Watcom 11 leaves two stray bytes after the entry, which are ignored. A module with several definitions, or with a definition and other contents, is `Unsupported`.

## Borland and Watcom

Borland's compilers also write OMF, but no object from one has been tested. Watcom's objects are read, and these parts are outside this reader:

- **Function ends.** Filler such as `mov eax, eax` needs rules of its own.
- **Linker maps.** `parse_link_map` reads Microsoft's format. `TLINK32` and `wlink` write their own.
- **Names.** Borland's `@foo$qv` needs demangling. Watcom's names are read for display by [watcom_names.cpp](../../src/gui/watcom_names.cpp); see [below](#watcom-c-names).
- **Generated names.** The rules for `__real@`, `??_C@`, `$SG` and `_$E1` are Microsoft's.
- **Debug information.** Borland and Watcom have their own formats. `read_object_debug_types` reads CodeView in COFF sections, so typed data is unavailable.
- **Builds.** Response capture, recorded builds and compiler proof all assume Microsoft tools.

## Watcom C++ names

The start of [watcom_names.cpp](../../src/gui/watcom_names.cpp) describes the format. `symbol_names.cpp` chooses the reader by the form of the name, since only Watcom writes `W?`. A C name such as `main_` says nothing about its compiler, so the GUI session passes on whether the project has a Watcom compiler when it indexes the project.

A digit in a name refers to an earlier identifier. Blocks (`.0`) don't count, although WLINK 10.6 and WDIS 11 count them when they read a name, and so give a wrong type for some static variables. The text that belongs to a generated object (`$W`) has its own numbering, and the object itself takes one number outside.

To check a change against Watcom's own text, write an object that defines each name at a known address and link it with `option map` and without `option mangledname`. The map then has WLINK's readable form. WLINK leaves generated objects out of the map. WDIS of Watcom 11 shows them all, but doesn't show the class of a vtable. Both cut off long texts, write template arguments in front of the class, and write the result type of a function around a static variable.

## Tests

`tests/diff_omf_library_tests.cpp` writes its libraries, and covers members, lookup, import definitions, damage and limits. `tests/omf_library_workflow.py` does the same for the commands. `diffzilla_diff_omf_library_tests --members library.lib …` lists every member of a real library with its place, name, and import or refusal, for a check against another reader.

`tests/diff_omf_tests.cpp` writes its modules record by record, so no real object is needed. It covers the mapping, name lookup, fixup threads, repeated data, COMDATs, duplicate names, external numbering, weak defaults, lines, every named refusal, limits and 20,000 corrupted inputs.

Those tests only show that the reader agrees with its author's reading of the specification, so a change to the mapping should also be checked against a real conversion. VC6's `LIB` converts OMF to COFF and warns `LNK4033`; the Visual Studio 2022 `lib.exe` refuses OMF with `LNK1107`, so the check can't be part of the regular test run. To compare the reader's view of an object with that conversion:

```
LIB /MACHINE:IX86 /OUT:object.lib object.obj
LIB /EXTRACT:object.obj /OUT:object.coff.obj object.lib
diffzilla_diff_omf_tests --same-as-converted object.obj object.coff.obj
```

It compares section sizes, storage, alignment, selection and bytes, every relocation's offset, type and final destination, and each symbol's location, value, class and weak default. COMDATs are matched by their symbol. The conversion doesn't mark OMF publics as functions, so that one difference is expected and isn't reported.

Visual C++ 6's `LIB` makes mistakes with Watcom objects, so a difference is not always an error of this reader:

- It warns `LNK4006` about a name "already defined" when an `EXTDEF` comes after the `PUBDEF` of the same name, and writes a second symbol for the external. The comparison uses the defined one.
- It loses some names. The references then go to another symbol of the module.
- It gives some local symbols the offset 0.
- It adds a continuation to the last COMDAT, not to the one that the record names.
- With line records, it writes function sizes that go past the section. Remove the line records from the copy that you convert.
- It refuses a module with too many COMDATs (`Too many SEGDEF/COMDAT records`).
- Two conversions at once can mix their output, unless each has its own `TMP` folder.

A linked image decides such a case. `diffzilla_diff_omf_tests --dump object.obj …` writes the sections, bytes, relocations and symbols of each object as tab-separated text. A script can add the addresses from a linker map, predict the linked bytes and compare them with the image.
