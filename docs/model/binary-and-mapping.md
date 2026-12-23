# Model A: the linked binary and the mapping

Rules for reading PE32 images, mapping their contents and comparing linked files. The linker examples use Microsoft Visual C++ 5 and 6 conventions. Examples based on linker runs describe VC6 behaviour.

## How to read this

- Rules are numbered A1 to A70. Each has a statement, a worked example, what an outsider can check, the severity if it is broken, and its source.
- **Left** is the original. **Right** is the rebuilt side. An extent `[a,b)` includes `a` and stops before `b`.
- **Severity**: FALSE-MATCH (claims equal when not; the worst), FALSE-DIFFERENCE, WRONG-LOCATION, MISSED-WARNING, REFUSAL (declines work it could have done).

## The reference image F

F is a small hand-built image. It does not need to run, so a test author can generate it with a short script. Most examples use it. All fill bytes in F are `00` unless stated.

PE32, i386, ImageBase `0x00400000`, SectionAlignment `0x1000`, FileAlignment `0x200`, SizeOfHeaders `0x400`, SizeOfImage `0x8000`, file size `0x2100` (8448 bytes).

| Section | RVA | VirtualSize | RawPtr | RawSize | Flags | File offset from VA |
|---|---|---|---|---|---|---|
| `.text` | 0x1000 | 0x0C34 | 0x0400 | 0x0E00 | 0x60000020 | VA − 0x400C00 |
| `.rdata` | 0x2000 | 0x0518 | 0x1200 | 0x0600 | 0x40000040 | VA − 0x400E00 |
| `.data` | 0x3000 | 0x2340 | 0x1800 | 0x0400 | 0xC0000040 | VA − 0x401800 |
| `.rsrc` | 0x6000 | 0x01A0 | 0x1C00 | 0x0200 | 0x40000040 | VA − 0x404400 |
| `.reloc` | 0x7000 | 0x0064 | 0x1E00 | 0x0200 | 0x42000040 | VA − 0x405200 |

Contents used by the examples:

| VA | What | Module |
|---|---|---|
| 0x401000 | `_foo`, 0x1D bytes, then 3 bytes of compiler fill | `main.obj .text` `[0x401000,0x401040)` |
| 0x401020 | `_bar`, 0x20 bytes | same |
| 0x401040 | `_baz`, 0x31 bytes | `util.obj .text` `[0x401040,0x4010A4)` |
| 0x401200, 0x401230, 0x401260 | three static initializer functions | `init.obj .text` `[0x401200,0x401290)` |
| 0x401BC0 | `_mainCRTStartup`, the entry point | `LIBC.LIB(crt0.obj)` |
| 0x401C22, 0x401C28, 0x401C2E | import thunks, 6 bytes each | `KERNEL32.LIB`, `USER32.LIB` members |
| 0x402000 | IAT, 0x14 bytes | linker-made |
| 0x402020 | debug directory, one entry, 0x1C bytes | linker-made |
| 0x4020A0 | `_g_name` at +0x00, `$SG1234` (`abc\0`) at +0x20 | `main.obj .rdata` `[0x4020A0,0x4020E0)` |
| 0x403038 | `_g_speed`, 4 bytes, `00 00 80 3F` | `main.obj .data` |
| 0x402400 | import directory, ILT, hint/name, ending 0x402496 | linker-made |
| 0x403000 | `.CRT$XCA`, 4 bytes of `00` | `LIBC.LIB(crt0init.obj)` |
| 0x403004 | `.CRT$XCU`, slots `00 12 40 00  30 12 40 00  60 12 40 00` | `init.obj` |
| 0x403010 | `.CRT$XCZ`, 4 bytes of `00` | `LIBC.LIB(crt0init.obj)` |
| 0x403034 | `_g_value`, 4 bytes | `main.obj .data` |
| 0x4033A0 | initialized data ends, BSS begins | |
| 0x403400 | raw data of `.data` ends | |
| 0x405340 | `.data` ends in memory | |

F is hand-built. In real VC6 output a `$SG` string sits in `.data`, not `.rdata`, and with `/Gf` or `/O2` it is a `??_C@` COMDAT. F uses `$SG1234` in `.rdata` as a stand-in for a string target.

---

# Part 1. Accounting for bytes

### A1. Every file byte has exactly one category
The file is divided by location into categories that do not overlap: `dos-header`, `dos-stub`, `rich-block` (a `DanS`...`Rich` block inside the stub, when present), `pe-signature`, `coff-header`, `optional-header`, `section-table`, `header-fill` (which may contain `bound-import`), per-section `content` and `tail`, `raw-gap` (between raw ranges), `certificate-table`, `debug-data`, `coff-symbols`, `overlay`. Import tables, the relocation table, the resource tree and the debug directory are second-level labels inside a section's `content`, and they never count a second time. The `rich-block` includes the 8, 16 or 24 zero bytes that follow the key. When the COFF symbol table lies inside a COFF debug entry, `coff-symbols` is a second-level label inside `debug-data` and does not count twice.

**Implementation limit.** The category partition report and these byte categories do not exist; the tool has different To do classes.

- **Example.** F must produce exactly this:

  | File range | Size | Category |
  |---|---|---|
  | 0x0000–0x003F | 0x40 | dos-header |
  | 0x0040–0x007F | 0x40 | dos-stub |
  | 0x0080–0x00DF | 0x60 | rich-block |
  | 0x00E0–0x00E3 | 0x04 | pe-signature |
  | 0x00E4–0x00F7 | 0x14 | coff-header |
  | 0x00F8–0x01D7 | 0xE0 | optional-header |
  | 0x01D8–0x029F | 0xC8 | section-table |
  | 0x02A0–0x03FF | 0x160 | header-fill |
  | 0x0400–0x1033 | 0xC34 | `.text` content |
  | 0x1034–0x11FF | 0x1CC | `.text` tail |
  | 0x1200–0x1717 | 0x518 | `.rdata` content |
  | 0x1718–0x17FF | 0xE8 | `.rdata` tail |
  | 0x1800–0x1BFF | 0x400 | `.data` content |
  | 0x1C00–0x1D9F | 0x1A0 | `.rsrc` content |
  | 0x1DA0–0x1DFF | 0x60 | `.rsrc` tail |
  | 0x1E00–0x1E63 | 0x64 | `.reloc` content |
  | 0x1E64–0x1FFF | 0x19C | `.reloc` tail |
  | 0x2000–0x203F | 0x40 | certificate-table |
  | 0x2040–0x2058 | 0x19 | debug-data |
  | 0x2059–0x20FF | 0xA7 | overlay |
- **Observable.** The category report for F equals this table row for row.
- **Severity.** WRONG-LOCATION.
- **Source.** PE spec for the structures; Reasoned for the partition; Linker, experiment X19 for the Rich block.

### A2. Categories always sum to the file size
For any input, including damaged files, the category sizes add up to the file's length. A byte that falls in no category could never be compared.

**Implementation limit.** The category partition report does not exist.

- **Example.** F: the rows of A1 add to `0x2100`. F cut to `0x1A00` bytes: `.data` content is `0x200` bytes, `.rsrc` and `.reloc` have 0, and the sum is `0x1A00`. Three findings: `.data` raw range runs `0x200` past end of file, `.rsrc` and `.reloc` raw ranges lie wholly past it.
- **Observable.** Sum equals `os.path.getsize` for F, for F with each header field randomized, and for F cut at every multiple of `0x40`. No crash.
- **Severity.** FALSE-MATCH.
- **Source.** Reasoned.

### A3. Section content and section tail are different things
Content is the first `min(VirtualSize, SizeOfRawData)` raw bytes. Tail is any raw bytes past `VirtualSize`. A tail byte is file padding: it can break byte identity, but it belongs to no symbol. A section with only uninitialized data has `SizeOfRawData` 0 and `PointerToRawData` 0, and owns no file bytes; its pointer is not an offset into the DOS header.

Watcom's linker (WLINK) fills in these fields differently. `VirtualSize` is 0 in every section, and `.bss` has a `SizeOfRawData` but a `PointerToRawData` of 0. Windows then takes `SizeOfRawData` as the size in memory and fills `.bss` with zeros. diffzilla reads such a section the same way: its virtual size is `SizeOfRawData`, and `.bss` has 0 raw bytes. A file made this way has no section tails, because the exact end of the content isn't recorded.

**Implementation limit.** The category partition report does not exist.

- **Example.** `.text` content is file `0x400–0x1033`, tail is `0x1034–0x11FF`. Flip `0x1100`: reported as "`.text` tail", no symbol named, not a code difference. Add a section with VA `0x8000`, VirtualSize `0x800`, raw 0, pointer 0: it reports 0 file bytes, `0x800` memory bytes.
- **Observable.** Category and absence of a symbol name in the report.
- **Severity.** WRONG-LOCATION.
- **Source.** PE spec.

### A4. Zero-filled memory has no file bytes
When `VirtualSize` exceeds `SizeOfRawData` the remainder exists only in memory. It is counted in a second sum, per section: `VirtualSize = content + virtual tail`. It never enters the file sum. A change in its size is visible only as a header change.

- **Example.** `.data`: content `0x400`, virtual tail `0x1F40` at `[0x403400,0x405340)`, sum `0x2340`. Change `.data` VirtualSize (file `0x230`) from `0x2340` to `0x4340`: file sum still `0x2100`, reported as a section-table difference at `0x230`, virtual tail now `0x3F40`.
- **Observable.** Two separate sums, both correct.
- **Severity.** MISSED-WARNING.
- **Source.** PE spec.

### A5. Header differences give the field name
A difference inside the headers is reported with its field name, not only an offset. `e_lfanew` is read, never derived: it does not follow from the number of Rich entries (6 entries gave `0xE0` and 7 gave `0xD8`).

- **Example.** In F: `0x3C` e_lfanew, `0xE6` NumberOfSections, `0xE8` COFF TimeDateStamp, `0xEC` PointerToSymbolTable, `0xF6` Characteristics, `0xFA` MajorLinkerVersion, `0xFC` SizeOfCode, `0x108` AddressOfEntryPoint, `0x114` ImageBase, `0x11C` FileAlignment, `0x130` SizeOfImage, `0x138` CheckSum, `0x178` directory 4 (certificate), `0x1E0` `.text` VirtualSize. Flip `0x139`: "CheckSum, byte 1 of 4".
- **Observable.** The field name appears in the report for each listed offset.
- **Severity.** WRONG-LOCATION.
- **Source.** PE spec.

### A6. The certificate table is found by file pointer
Data directory 4 stores a file offset, unlike every other directory. Certificates are not loaded into memory. The table starts on an 8-byte boundary, with zero padding before it if needed.

- **Example.** F directory 4 is `(0x2000, 0x40)`. That means file `0x2000–0x203F`. Read as an RVA it would land on the IAT at VA `0x402000`, and that is the bug to catch. Flip file `0x2010`: "certificate-table". If raw data ended at `0x1FFC`, the 4 zero bytes before the table are padding and still counted.
- **Observable.** Category of `0x2010`; `.rdata` shows no difference.
- **Severity.** WRONG-LOCATION.
- **Source.** PE spec.

### A7. Debug data and COFF symbols can sit outside every section
A debug directory entry gives an RVA and a file pointer. RVA 0 means the data is unmapped, so its bytes are `debug-data`. A non-zero RVA means they are section content with a second-level label. The COFF symbol table, when present, is `18 × NumberOfSymbols` bytes plus a string table whose first 4 bytes give its length. In real VC6 output with `/DEBUGTYPE:COFF`, the symbol table lies inside the COFF debug entry, with a 2-byte hole after it before the next entry. Every such entry has RVA 0 and its data follows the last section. The example below places the table outside every entry, where it is its own category.

- **Example.** F directory 6 is `(0x2020, 0x1C)`: the entry is `.rdata` content at file `0x1220`. It gives AddressOfRawData 0, PointerToRawData `0x2040`, SizeOfData `0x19`. Flip `0x1224`: "`.rdata` content, debug directory TimeDateStamp". Flip `0x2045`: "debug-data". Set PointerToSymbolTable to `0x2059`, NumberOfSymbols 2, string table length 4: `coff-symbols` is `0x2059–0x2080`, overlay shrinks to `0x2081–0x20FF`, the sum is still `0x2100`.
- **Observable.** Categories and the sum.
- **Severity.** WRONG-LOCATION.
- **Source.** PE spec; Linker, experiment X18 for placement in real VC6 output.

### A8. The overlay counts
Whatever follows the last known structure is overlay. It takes part in every comparison.

- **Example.** F overlay is `0x2059–0x20FF`. Right differs only at `0x20F0`: not identical, one difference, "overlay at 0x20F0". A tool that compares only sections would say identical.
- **Observable.** Verdict and location.
- **Severity.** FALSE-MATCH.
- **Source.** Reasoned.

### A9. "Identical" means the two files are equal byte for byte
Same length and every byte equal, unmasked. Nothing else can produce this verdict: not a full mapping match, not all-green modules, not a high score. The check needs no parsing, so it works on any input.

- **Example.** F against a copy of F: identical. F against F plus one `00` at `0x2100`: not identical. Two equal text files: identical, with structural reporting declined and the reason given. All mapped symbols matching, with one byte differing in `.text` tail: not identical.
- **Observable.** Agreement with `cmp` over any pair of files.
- **Severity.** FALSE-MATCH.
- **Source.** Product requirement.

### A10. Flipping any one byte stops the verdict and is reported at that byte
This applies at every offset, including bytes that change how the file parses. The byte-level report does not depend on parsing either side.

- **Example.** XOR each of the 8448 offsets of F with `0xFF`, one at a time. Each run: not identical, exactly one differing byte, at that offset, categorized from the unflipped side. Spot checks:

  | Offset | Expected category |
  |---|---|
  | 0x03C | dos-header, e_lfanew (right no longer parses; location still given) |
  | 0x0A0 | rich-block |
  | 0x0E6 | coff-header, NumberOfSections |
  | 0x138 | optional-header, CheckSum |
  | 0x300 | header-fill |
  | 0x405 | `.text` content |
  | 0x1100 | `.text` tail |
  | 0x1BA0 | `.data` content, in the BSS zone (A31) |
  | 0x1C04 | `.rsrc` content, resource directory TimeDateStamp |
  | 0x1F00 | `.reloc` tail |
  | 0x2010 | certificate-table |
  | 0x20F0 | overlay |
- **Observable.** The loop above, with no expected file needed.
- **Severity.** FALSE-MATCH.
- **Source.** Reasoned.

### A11. An inserted or removed byte reports the length change and the true first disagreement
The first disagreement is where the two files first differ, which may be later than the edit. A later location is correct when the edit sits in a run of equal bytes.

- **Example.** Delete F's byte at `0x1100`. Right is `0x20FF` long. The tail is all zero, so the files agree through `0x11FE`. First disagreement is `0x11FF`: left `00`, right `50` (the first byte of `.rdata`). Reporting `0x1100` would claim knowledge the bytes do not give. Report: "length differs by 1; first disagreement 0x11FF".
- **Observable.** Exact offset and length delta.
- **Severity.** WRONG-LOCATION.
- **Source.** Reasoned.

### A12. Self, swap and repeat
Three properties with no expected value. Comparing a file with itself gives identical and zero differences in every class. Swapping left and right gives the same verdict and counts, with sides exchanged and missing and extra exchanged. Running twice gives the same report.

- **Example.** Right is F plus one byte: compare(F, right) reports "1 byte only in right at 0x2100"; compare(right, F) reports "1 byte only in left at 0x2100". F against itself with a mapping containing an overlap: identical, zero differences, one mapping error (A34).
- **Observable.** Run on any pair; diff the reports after exchanging labels.
- **Severity.** FALSE-DIFFERENCE.
- **Source.** Reasoned.

### A13. Masks change the report and never the verdict
For any mask, the verdict equals the unmasked verdict. Masked plus unmasked differing bytes equal the total, and the masked count is still shown. Resolve masks on each side, then combine the covered file offsets. A covered offset on either side is excluded from the masked file measure.

- **Example.** Files differ only at `0xE8–0xEB`, mask covers them: "NOT IDENTICAL. 4 bytes differ: 4 masked, 0 unmasked." A mask covering the whole file with one differing byte: "NOT IDENTICAL. 1 byte differs: 1 masked." Equal files with any mask: identical.
- **Observable.** Run each comparison with and without a mask; verdict and total are unchanged.
- **Severity.** FALSE-MATCH.
- **Source.** Product requirement.

---

# Part 2. How the linker lays things out

### A14. The section table has a fixed shape
Virtual addresses ascend and are adjacent after rounding: next VA = round_up(VA + VirtualSize, SectionAlignment). Raw pointers and raw sizes are multiples of FileAlignment. SizeOfImage is the last VA plus its rounded VirtualSize. A violation is a finding about the file, and comparison continues.

- **Example.** F `.data`: `0x3000 + 0x2340 = 0x5340`, so `.rsrc` is at `0x6000`. SizeOfImage: `0x7000 + round_up(0x64) = 0x8000`. Set `.rsrc` VA to `0x5400` and the report says "`.rsrc` VA not aligned to SectionAlignment", while byte comparison still runs.
- **Observable.** Finding text and the continued report.
- **Severity.** MISSED-WARNING.
- **Source.** PE spec.

### A15. Section order and merges are read from the file, not assumed
The usual LINK order is code, read-only data, data, optional `.idata`, `.rsrc`, `.reloc`. Whether imports get their own `.idata` or sit in `.rdata`, and whether `.CRT` lands in `.data`, depends on linker version and options. So tables are found through data directories and never by section name.

- **Example.** F has no `.idata`. Imports are found from directory 1 `(0x2400, 0x3C)` and directory 12 `(0x2000, 0x14)`. Rebuild F with the same tables in a section named `.idata`: the import report has the same content, plus one section-layout difference. A tool searching for `.idata` would say "no imports" on F, which is the failure to catch.
- **Observable.** Import list on both variants.
- **Severity.** MISSED-WARNING.
- **Source.** PE spec for directories; Linker, experiment X3 for what VC5 and VC6 do.

### A16. Grouped sections: `$` is dropped and the suffix sets the order
An object section `.text$X` lands in image `.text`. Contributions with the same full name form one block. Blocks sort by byte value of the full name (case-sensitive), and only among names with the same base name. A name with no `$` comes first. Different base names, such as `.idata$5` and `.rdata`, are not sorted against each other: `.idata$5` comes first in `.rdata`, and the other `.idata` groups come after the rest. An image section name never contains `$`.

- **Example.** Valid: `.CRT$XCA` at `0x403000`, `.CRT$XCU` at `0x403004`, `.CRT$XCZ` at `0x403010`. A mapping that puts `.CRT$XCU` at `0x403000` and `.CRT$XCA` at `0x40300C` gets "group order impossible: XCU before XCA". A mapping that gives an image section the name `.text$x` is an error.
- **Observable.** Mapping findings.
- **Severity.** WRONG-LOCATION.
- **Source.** PE spec; Linker, experiment X14 for case sensitivity and for how merged names sort.

### A17. One link order must explain every group
Inside a group, contributions follow the order objects were linked. The same order applies to COMDATs and to objects in libraries. Objects in libraries follow the objects supplied directly to the linker in the order they were pulled in, whatever the member order inside the library or the library's place on the command line. One link has one order, so all groups must agree. When they cannot, the mapping or the link was unusual and the tool says so. Two cases are known not to agree. First, common symbols are placed after all `.bss` contributions with the objects supplied directly to the linker in reverse link order. Second, after an incremental relink an edited object moves in `.text` while its `.rdata` does not move.

**Implementation limit.** The "no single order" finding does not exist.

- **Example.** Mapping puts `main.obj` before `util.obj` in `.text`, and `util.obj` before `main.obj` in `.rdata`. Finding: "no single object order fits `.text` and `.rdata`". With an input list `main.obj util.obj` and a mapping showing `util.obj` first in both: finding on the list, giving the first pair out of order.
- **Observable.** Finding lists both groups and both objects.
- **Severity.** MISSED-WARNING.
- **Source.** Linker, experiment X4; COMDATs under `/ORDER` are exempt.

### A18. COMDAT selection leaves one copy, and the mapping gives that copy's object
Selection values: 1 no duplicates (error), 2 any, 3 same size, 4 exact match, 5 associative (included only if the linker includes its parent), 6 largest. The dropped copies add no bytes. A rebuilt object that still contains a dropped copy is not a mismatch.

- **Example.** `??0Foo@@QAE@XZ`, selection 2, `0x20` bytes, in `main.obj` and `util.obj`, linked in that order. The image has one copy, in `main.obj`'s position. Whole-image mode compares it once. `util.obj`'s copy is not reported missing. With selection 6 and sizes `0x20` and `0x30`, the `0x30` copy survives.
- **Observable.** One comparison row; no "missing" row. Right MAP's object column agrees with the mapping.
- **Severity.** FALSE-DIFFERENCE.
- **Source.** PE spec for the values; Linker, experiment X5 for which copy "any" picks.

### A19. Unreferenced COMDATs are removed by default
VC6 LINK removes unreferenced packaged functions unless `/OPT:NOREF` or `/DEBUG` applies. A symbol in a rebuilt object but absent from the image is not necessarily wrong. A plain (non-COMDAT) function in a `.text` section is never removed this way.

- **Example.** `util.obj` built with `/Gy` contains `_unused`, `0x10` bytes, absent from the left. Result: "in rebuilt object, not in image", no difference counted. If the right exe does contain it, because the rebuild linked with `/DEBUG`, it is an extra (A65).
- **Observable.** Row status and class counts.
- **Severity.** FALSE-DIFFERENCE.
- **Source.** Linker, documented.

### A20. Identical COMDAT folding gives one address and several names
With VC6 the linker folds identical COMDATs by default: ICF is on when no `/OPT` is given, and off only with `/OPT:NOICF`, `/OPT:NOREF` or `/DEBUG`. The MAP gives the survivor's object for every alias, and the survivor is not necessarily the first in link order. Read-only data does not fold. Two symbols at one address with one extent are not an overlap. This also happens without ICF: a `??_G` and its `??_E`, and CRT aliases. Whole-image mode compares each rebuilt function against the same bytes.

- **Example.** `_getA` and `_getB` both at `0x401100`, bytes `B8 01 00 00 00 C3`. No overlap finding. Both rebuilt functions match if each has those 6 bytes. If rebuilt `_getB` is `B8 02 00 00 00 C3`: `_getA` matches, `_getB` differs at +1, and the right exe has two functions where left has one. The surviving object's module owns the shared body. A folded alias can belong to a different module.
- **Observable.** Two rows, one address, no overlap finding.
- **Severity.** FALSE-DIFFERENCE.
- **Source.** VC6 linker documentation for `/OPT:ICF[,iterations]`: folding runs in two passes unless a count is given. The number of passes was not tested. Experiment X6 for the default, read-only data and MAP output.

### A21. Code fill: the compiler's is object bytes, the linker's is calculated
Fill inside an object's `.text` belongs to that object's raw data and is compared as real bytes. This applies with or without `/Gy`: a COMDAT's raw data includes the compiler's fill too. The compiler's byte is `90`. Fill between contributions is the linker's: calculated, not attributed to a module. The VC6 linker writes `CC` there. A code gap is fill-valued when every byte in it is `CC`, `90` or `00`, whichever tool wrote it. If two sides use different fill bytes, that is a difference of class `fill`, never `code`.

- **Example.** `main.obj .text` has 3 fill bytes at `0x40101D`. They are contribution bytes. If rebuilt has `CC CC CC` where left has `90 90 90`: 3 bytes differ inside `main.obj .text`, labelled as fill-valued. Between `util.obj .text` ending at `0x4010A4` and the next contribution at `0x4010B0`, hand-built F has 12 bytes of `90`, where a real VC6 link writes `CC`. Against a right side with 12 of `CC`: class `fill`, 12 bytes, no module.
- **Observable.** Class and module on each row.
- **Severity.** WRONG-LOCATION.
- **Source.** Linker, experiment X1.

### A22. Data fill is zero, and zero is ambiguous
Gaps between data contributions are `00`. Because real data is often zero too, a zero byte in a gap cannot by itself prove it is padding (see A46).

- **Example.** `char c = 1;` at `0x403040`, next contribution at `0x403044`: bytes `01 00 00 00`. The three zeros fit padding. They would fit a 4-byte `int c = 1` equally well.
- **Observable.** Extent state shows `inferred`, not `proved`, for this symbol unless other evidence exists.
- **Severity.** FALSE-MATCH.
- **Source.** Linker, sure; check with X2.

### A23. Incremental links leave visible traces
An incrementally linked image has padded code and data and may contain jump thunks. `/OPT:REF`, `/OPT:ICF` and `/ORDER` force a full link. Thunks and padding are linker-made. A rebuild linked incrementally against a non-incremental original is one cause, not thousands of code differences. The real form is one `E9` per function in a table at the start of `.text`, `CC` up to the first function, and calls that go through the table. An incremental MAP has no `@ILT+` lines and no Static symbols, so the table is found from the bytes, not the MAP.

- **Example.** Right `.text` starts with five `CC`, then `E9 F6 01 00 00` at `0x401005` (jump to `0x401200`, since `0x40100A + 0x1F6 = 0x401200`), one `E9` per function. Report: "right appears incrementally linked", shown first; function comparisons still run, with the thunks attributed to the linker.
- **Observable.** The single leading finding.
- **Severity.** FALSE-DIFFERENCE.
- **Source.** Linker, documented for padding and thunks; Linker, experiment X15 for the exact form.

### A24. Import tables have a fixed internal layout
Directory: 20-byte entries ending in an all-zero entry. ILT and IAT: 4-byte entries ending in zero, identical until bound. High bit set means import by ordinal. Hint/name entries: 2-byte hint, name, NUL, and a pad byte if the next entry would otherwise start on an odd offset. In real VC6 output the directory and DLL-name order follow the library order on the command line, but the ILT and IAT blocks are sorted by DLL name in ASCII order. The function order inside a DLL can change with library order alone.

- **Example.** F, RVAs:

  | RVA | Bytes or meaning |
  |---|---|
  | 0x2000 IAT | `50 24 00 00  5E 24 00 00  00 00 00 00  7C 24 00 00  00 00 00 00` |
  | 0x2400 directory | entry 0: ILT `0x243C`, stamp 0, chain 0, name `0x246E`, IAT `0x2000`. entry 1: ILT `0x2448`, stamp 0, chain 0, name `0x248A`, IAT `0x200C`. entry 2: 20 zero bytes |
  | 0x243C ILT | same 20 bytes as the IAT |
  | 0x2450 | `ExitProcess` entry (14 bytes) |
  | 0x245E | `GetTickCount` entry (15 + 1 pad) |
  | 0x246E | `KERNEL32.dll\0` + 1 pad |
  | 0x247C | `MessageBoxA` entry (14 bytes) |
  | 0x248A | `USER32.dll\0` + 1 pad, ends 0x2496 |

  Tool's reading: KERNEL32: ExitProcess, GetTickCount. USER32: MessageBoxA. Change an IAT entry to `0x80000010`: that slot is "by ordinal 16", not an RVA. A non-zero stamp with addresses in the IAT means bound (A66).
- **Observable.** Import list; a difference between ILT and IAT in an unbound image is a finding.
- **Severity.** WRONG-LOCATION.
- **Source.** PE spec; Linker, experiment X10 for order and pads as really written.

### A25. Thunks and call forms are distinct
`FF 25 addr32` is a 6-byte thunk body with an IAT slot address at +2. A call via the thunk is `E8 rel32`. A `dllimport` call is `FF 15 addr32` with no thunk. The same source call compiled the two ways gives different bytes and possibly a different number of thunks. In real output thunks are 6 bytes apart in runs among the CRT code, in the order they were pulled in, and not gathered at the end of `.text` as F shows them.

- **Example.** F thunk at `0x401C22`: `FF 25 00 20 40 00`, target IAT slot `0x402000`, ExitProcess. Left calls `E8 ..` to the thunk, right calls `FF 15 00 20 40 00`: reported as a code difference at the call site, "call form differs: via thunk / via IAT", with the same import proved on both sides.
- **Observable.** Row text and the import identity.
- **Severity.** FALSE-DIFFERENCE.
- **Source.** Linker, sure for the encodings; Linker, experiment X10 for where thunks are placed and their spacing.

### A26. `.CRT` tables are ordered pointer tables with sentinels
`.CRT$XCA` and `.CRT$XCZ` bracket the initializers in `.CRT$XCU`. Each slot is a 4-byte absolute pointer. The CRT walker skips NULL entries, so a zero slot is legal and points at nothing.

- **Example.** F: `.CRT$XCU` contains `0x401200`, `0x401230`, `0x401260`. `.CRT$XCA` and `.CRT$XCZ` contain zero and are sentinels, not links. A zero slot at `0x403008` is reported as "empty slot", not as a link to address 0 and not as an error.
- **Observable.** Three links from F; zero slots produce no target row.
- **Severity.** FALSE-DIFFERENCE.
- **Source.** Linker, documented (CRT initialization, `_initterm`); Linker, experiment X3 for the merge target and X9 for zero slots in real output.

### A27. `.rdata` and EH data mix linker-made and object bytes
Linker-made: debug directory, and import tables when merged here. From objects: strings, floats, vtables, RTTI, and C++ EH tables. Where they land depends on the compiler flags. With `/Gf` or `/O2`, strings are `??_C@` COMDATs in writable `.data`; with `/GF` they are in `.rdata`. `??_R0` is in `.data` and `??_R1` to `??_R4` are in `.rdata$r`. On i386 there is no `.pdata`: exception handling is frame-based, data directory 3 is empty, and the EH tables are ordinary relocated data. The magic number alone does not identify a FuncInfo record: the same four bytes also occur by chance in code and data.

- **Example.** A FuncInfo record starts `20 05 93 19` (magic `0x19930520`), followed by a state count and pointers, each pointer a reference field. A difference in a pointer field is checked per A61. Data directory 3 at `0x170` non-zero on i386: finding, since neither VC5 nor VC6 is expected to write one.
- **Observable.** Fields inside EH data appear as references; directory 3 finding.
- **Severity.** MISSED-WARNING.
- **Source.** Linker, sure for frame-based x86; Linker, experiment X17 for placement, magic and MAP listing.

### A28. `.reloc`, when present, is a complete list of absolute fields
Blocks: 4-byte page RVA, 4-byte block size, then 2-byte entries (4-bit type, 12-bit offset). Type 3 is a 4-byte absolute field. Type 0 is padding to a 4-byte boundary. Relative fields (`E8 rel32`) have no entry. VC6 omits `.reloc` from release EXEs, shown by Characteristics bit `0x0001`. When present, the list must agree with the mapping's absolute references in both directions. The `.reloc` section's VirtualSize can exceed the directory 5 size; the extra bytes are `00` and the MAP lists no group for the section.

- **Example.** Bytes `00 10 00 00  10 00 00 00  12 30  41 30  02 31  00 00` mean page `0x1000`, size `0x10`, fields at `0x401012`, `0x401041`, `0x401102`, one pad. Mapping has no reference at `0x401041`: "relocation entry with no mapped reference". Mapping claims an absolute reference at `0x401200` with no entry: "mapped reference with no relocation entry". On a stripped image: one note, "no relocation table; references can't be cross-checked".
- **Observable.** Each finding, and the note.
- **Severity.** MISSED-WARNING.
- **Source.** PE spec; Linker, documented (Pietrek, VC6 behaviour).

### A29. Resources are a sorted three-level tree
Levels: type, name, language. Each directory has a timestamp at +4. Named entries precede ID entries, each set ascending, with names uppercased. Directory offsets are relative to the resource section; a data entry's offset is an RVA. Data follows `.rc` order, 8-aligned. The last data can end before VirtualSize. Directory timestamps are 0 in real output.

- **Example.** F: root at RVA `0x6000`, timestamp at file `0x1C04`. A data entry for (`RT_VERSION` = 16, 1, 1033) has offset `0x60C0` and size `0xDC`, ending at `0x619C`, 4 bytes before VirtualSize ends at `0x61A0`. ID entries `16` before `3` in one table: finding "resource directory not sorted".
- **Observable.** Tree listing with paths; sort finding.
- **Severity.** WRONG-LOCATION.
- **Source.** PE spec; Linker, experiment X16 for real stamps and name sorting.

### A30. `/MERGE` separates an object section's name from where it lands
`/MERGE:from=to` puts `from` inside `to`. So a contribution is identified by object and object section name, with the image section only its location. An object's `.rdata` inside image `.text` is not an error on its own.

- **Example.** With `/MERGE:.rdata=.text`, `main.obj .rdata` sits at `0x401A00`. It pairs with rebuilt `main.obj .rdata`. No "wrong section" finding unless the other side placed it elsewhere (A65).
- **Observable.** Pairing and absence of a finding.
- **Severity.** FALSE-DIFFERENCE.
- **Source.** Linker, documented.

### A31. BSS sits at the end of `.data`, and its start is not stored
Uninitialized contributions follow initialized ones in the same image section. Raw size covers initialized data rounded up to FileAlignment. So up to one FileAlignment minus one bytes of BSS have file bytes, and the headers give only limits for where BSS starts. The start must come from the mapping or the MAP. The linker does not trim trailing zeros from initialized data. A section named by `#pragma bss_seg` is its own image section, with raw size 0, placed before `.data`.

- **Example.** F: initialized data ends at `0x4033A0`, raw ends at `0x403400`. The `0x60` bytes at file `0x1BA0–0x1BFF` are file-backed zeros in the BSS zone. Flip file `0x1BA0`: `.data` content, and if a BSS symbol covers it, that symbol is named, with "non-zero file byte under uninitialized data". The headers alone give only `0x403200 < init end <= 0x403400`.
- **Observable.** Location row and note.
- **Severity.** MISSED-WARNING.
- **Source.** PE spec for raw and virtual sizes; Linker, experiment X8 for boundaries and trimming of trailing zeros.

### A32. The MAP is a partial witness
Documented contents: module name, timestamp, groups with start, length, name and class, public symbols with address, flat address and object, entry point. Not given: symbol sizes, per-object contribution boundaries, fill. Static functions appear under a "Static symbols" heading after the entry point (all code, flag `f`, grouped by object and not sorted by address). The compiler labels `__TI`, `__CT`, `__CTA`, `??_R*` and `__real@` are listed. Static data, function-local statics, guards, `$L`, `$T`, `$SG`, `_$S` and absolute symbols are never listed. Commons are listed with the object column `<common>`. Flag `f` is the COFF function type and flag `i` marks a function in a COMDAT or a weak alias of one. So absent from the MAP does not mean absent from the exe, and MAP-derived sizes are inferences.

- **Example.**
  ```
   Timestamp is 3a1b2c3d
   Preferred load address is 00400000
   Start         Length     Name        Class
   0001:00000000 00000c34H .text        CODE
   0003:00000004 0000000cH .CRT$XCU     DATA
   Address         Publics by Value    Rva+Base     Lib:Object
   0001:00000000       _foo             00401000 f   main.obj
   0001:00000020       _bar             00401020 f   main.obj
   entry point at      0001:00000bc0
  ```
  `_bar` minus `_foo` is `0x20`. That is an upper limit for `_foo`, whose real size is `0x1D`. `$SG1234` is not listed but exists at `0x4020C0`; it must not be called missing.
- **Observable.** No "missing" finding based on MAP absence alone; no size labelled proved from MAP arithmetic.
- **Severity.** FALSE-DIFFERENCE.
- **Source.** Linker, documented for contents; Linker, experiment X7 for statics, labels and flags.

### A33. A MAP must agree with its exe
The MAP timestamp must match the executable header. A mismatch rejects the whole MAP: no name, group or object from it is used, and the diagnostic identifies the timestamp. The comparison then stops with that diagnostic or continues as a comparison with no MAP (A62). When the timestamps match, each symbol line is checked: `Rva+Base` must equal ImageBase + section RVA + offset. An inconsistent symbol line is reported by line number and that symbol is left out. The other lines of that MAP are still used. Neither failure changes the byte verdict.

- **Example.** Exe `0xE8` has `3A1B2C3D`, MAP says `3a1b2c40`: "MAP timestamp doesn't match exe". Line `0001:00000020 _bar 00401030`: F says `0x401020`, so that line is inconsistent, reported with its line number.
- **Observable.** Timestamp rejection or a line-specific warning. The byte verdict is still available.
- **Severity.** WRONG-LOCATION.
- **Source.** Linker, documented.

---

# Part 3. What a correct mapping says

### A34. Contributions never overlap
No byte can come from two contributions. The report gives both names and the exact shared range. It does not silently clip either one.

- **Example.** `main.obj .text [0x401000,0x401040)` and `util.obj .text [0x401030,0x4010A0)`: "overlap of 0x10 bytes at [0x401030,0x401040)". Folded COMDATs (A20) are one contribution with two symbol names, so they do not trigger this.
- **Observable.** Finding with both names and range.
- **Severity.** WRONG-LOCATION.
- **Source.** Reasoned.

### A35. A contribution lies in one section and in the right zone
It lies inside one section's `[VA, VA+VirtualSize)`. It does not cross sections. It does not enter the alignment hole after a section, the headers, or anything past SizeOfImage. An initialized contribution with non-zero bytes must have file bytes. BSS contributions come after initialized ones in the same image section. A named `bss_seg` section is the exception: it is a separate image section placed before `.data`.

- **Example.** All errors in F: `[0x401C00,0x402010)` crosses `.text` into `.rdata`. `[0x401C30,0x401C40)` passes VirtualSize end `0x401C34`. `[0x400300,0x400400)` is headers. `[0x408000,0x408010)` is past SizeOfImage. `foo.obj .data`, non-zero, at `0x403500`, has no file bytes, since raw ends at `0x403400`. A `.bss` contribution at `0x403100` before a `.data` contribution at `0x403200` contradicts A31.
- **Observable.** One finding each.
- **Severity.** WRONG-LOCATION.
- **Source.** PE spec; Reasoned; X8 for the BSS order.

### A36. Each symbol belongs to one contribution
A symbol outside every contribution, or whose stated size runs past its contribution's end, is a mapping error. One symbol cannot span two objects.

- **Example.** `_orphan` at `0x401BE0`, with no contribution there: "symbol outside any contribution". `_x` at `0x401030`, size `0x20`, in `main.obj .text` ending `0x401040`: "runs 0x10 past its contribution". Past the section end at `0x401F00`: both findings apply.
- **Observable.** Findings and symbol names.
- **Severity.** MISSED-WARNING.
- **Source.** Reasoned.

### A37. Every section byte is contributed, calculated padding, or unmapped
For each section, contributions + calculated padding + unmapped = VirtualSize. A gap is calculated padding when it is fill-valued and ends at an aligned start (A46). Anything else is unmapped, reported with range and first bytes, and counted as not proved.

- **Example.** `.text`, `0xC34`: contributions `0xC10` + padding `0x14` + unmapped `0x10` = `0xC34`. Gap `[0x4010A4,0x4010B0)` of `90` before a 16-aligned start: padding. Gap `[0x401800,0x401810)` starting `55 8B EC 5D C3`: unmapped real bytes, a finding.
- **Observable.** The three numbers, per section, summing to VirtualSize.
- **Severity.** FALSE-MATCH.
- **Source.** Reasoned.

### A38. Padding is calculated, not stored
The mapping stores origins. Padding comes from sizes, addresses and bytes. Mapped real data posing as padding, or padding inside a contribution past its object's size, are errors.

- **Example.** Two runs, one mapping with a linker-made area covering `[0x4010A4,0x4010B0)` and one without it. If the bytes are all `90`, the results are identical. If that area contains `55 8B EC C3 ...`: "bytes under a linker-made area aren't fill or a known linker structure". `main.obj .text` mapped as `0x4C` while the rebuilt object's raw section is `0x40`, with the extra 12 bytes `90`: "contribution includes 12 bytes of fill".
- **Observable.** Result equality and the two findings.
- **Severity.** WRONG-LOCATION.
- **Source.** Product requirement.

### A39. Each module has exactly one origin
The origin is one of five values: `object`, `library` (with library and member name), `import-library`, `resources` or `linker`. Origin must match what the bytes are. Bytes that were part of an object belong to that object's module; bytes the linker added are marked linker-added. Import thunks are `import-library`. The import directory, ILT, IAT, hint/name entries and DLL names are `linker`, as are headers, section table, `.reloc`, debug directory, incremental thunks and fill. Per-slot detail (which DLL and function) is given only in the reports, and only the module's origin is stored. Resource bytes are `resources`. A linker-made module has no rebuilt object to compare in whole-image mode. An object module with no rebuilt object is "not compared", never matched. A common symbol has no object in the MAP (its object column reads `<common>`), so the MAP alone gives it no module.

- **Example.** `LIBC.LIB(crt0.obj)`: object in a library. `crt0.obj` under "object in a library" with no library name: error. `main.obj` claiming `[0x402000,0x402014)`, the IAT per directory 12: "origin contradiction: IAT claimed by an object". The thunk at `0x401C22` is `import-library`, and the IAT at `0x402000` is `linker`. `extra.obj` with no rebuilt file: `0x60` bytes "not compared".
- **Observable.** Counts per origin; findings.
- **Severity.** MISSED-WARNING.
- **Source.** Reasoned. Linker, experiments X7, X8 and X10 for imports and commons.

### A40. A contribution must agree with its rebuilt object section
Mapped size against object raw size. Mapped start against object alignment flags: bits 20–23 of Characteristics, where `0x00500000` means 16 bytes. Starts always sit on their flag. A gap before a start can still be larger than that item's own flag, because an object section of size zero still aligns the address.

- **Example.** `util.obj .text` flags `0x60500020`: start must be a multiple of 16. `0x401040` is fine, `0x401043` is impossible. Mapped size `0x64`, object raw `0x68`: "rebuilt contribution is 4 bytes larger", a finding on the rebuild, not a mapping error.
- **Observable.** Each finding.
- **Severity.** WRONG-LOCATION.
- **Source.** PE spec for flags; Linker, sure; X13 for real alignments.

### A41. Reference fields must decode to their stated target
A field is 4 bytes, inside one contribution, overlapping no other field. An absolute field contains target + addend. A relative field contains target − (field + 4).

- **Example.** Field `0x401012`, bytes `34 30 40 00`, target `_g_value` at `0x403034`: correct. Target `_arr` at `0x403030` + 4: correct. Stated target `_g_other` at `0x403040`: "field holds 0x403034, target is 0x403040". `E8` at `0x401020`, field `0x401021`, bytes `DB 00 00 00`: target `0x401100`. Fields at `0x401012` and `0x401014`: "fields overlap by 2 bytes". Field at `0x40103E`: "crosses contribution end".
- **Observable.** Findings; none for the correct ones.
- **Severity.** WRONG-LOCATION.
- **Source.** PE spec for i386 relocation types; Reasoned.

### A42. Demangled names and raw COFF section offsets do not prove identity
Identity comes from an exact decorated name within the right module, from position in an already proved pair (A61, A69), or from an equal offset with the bytes before it proved equal. Offset alone is not enough, and a demangled name never is.

- **Example.** `?bar@Foo@@QAEXXZ` and `?bar@Foo@@UAEXXZ` both read as `Foo::bar`, one virtual. They are not paired. Raw offset: left target at `main.obj .rdata + 0x20` is `abc\0`. Rebuilt `.rdata` has an extra string earlier, so `+0x20` is `xyz\0`, and `abc\0` is at `+0x24`. Equal offset does not pair them; the field is "not proved" and the earlier extra string is the reported cause.
- **Observable.** Pair lists; the field's status.
- **Severity.** FALSE-MATCH.
- **Source.** Product requirement.

### A43. Numbered and static names need care
Numbers in `$SG1234`, `$L1234`, `$T123`, `_$E12` change with compilation, so an equal number proves nothing. Static names may repeat across modules, so pairing is limited to one module.

- **Example.** Left `$SG1234` at contribution `+0x20`. Rebuilt has `$SG1234` at `+0x10` and `$SG5678` at `+0x20`. It pairs with `$SG5678` if the bytes before `+0x20` are proved equal, otherwise "not proved". It never pairs with `$SG1234`. `_helper` is static in `a.obj` and `b.obj`: two rows, each paired with its own module.
- **Observable.** Pair lists.
- **Severity.** FALSE-MATCH.
- **Source.** Reasoned.

### A44. Mapping errors do not change the verdict or stop other modules
The verdict comes from bytes only. An error in one module does not prevent reports for others. Errors are counted and shown.

- **Example.** Equal files with an overlap in `main.obj`: identical, plus "1 mapping error". Unequal files with the same mapping: `util.obj` rows still appear in full.
- **Observable.** Verdict; presence of unrelated rows.
- **Severity.** REFUSAL.
- **Source.** Reasoned.

---

# Part 4. Extents: where things end

### A45. Each extent is proved, inferred or unknown, and the state is visible
- **Proved**: the end comes from evidence that does not depend on neighbours, the bytes were compared up to it, and no neighbour contradicts it. Evidence: a rebuilt data COMDAT section that contains one symbol, CodeView procedure length, a debug type size from the PDB, or VirtualSize at a section's last contribution. The raw size of a rebuilt code COMDAT is not evidence: most code COMDATs contain trailing `90` fill, so the section is longer than the function.
- **Inferred**: the end comes from layout or from a stated size with no evidence from a separate source, and layout does not contradict it.
- **Unknown**: no stated size and no neighbour, or evidence that conflicts.

A stated size followed by fill up to an aligned neighbour (A46) settles the row: the row reads `matched`, and settling changes no score. That is a statement about the row, not new evidence about the end. The extent's state is still as defined above.

**Implementation limit.** The three-state extents are not reported.

- **Example.** `_foo` at `0x401000`, CodeView length `0x1D`, bytes equal: proved. `_g_value`, mapping states 4, next symbol at `0x403038`, no debug info: inferred. Last symbol before raw end, no size, no neighbour: unknown. `_c` at `0x403041`, stated size 1, then `00 00` up to a neighbour at `0x403044`: a layout fit, so the row settles to `matched` and the extent is still inferred.
- **Observable.** State on each symbol row.
- **Severity.** FALSE-MATCH.
- **Source.** Reasoned. objdiff flags next-symbol sizes as inferred, so this is at least that strict.

### A46. A size followed by fill up to an aligned neighbour is fine
With start X, size N, neighbour U: the gap is `U − (X+N)`. The alignment A is the alignment of the next item's object section, read from the object (zero-size sections count). Inside one section, the compiler's own gap between two symbols gives it. There is no fixed ceiling. When the object is not known, A is the lowest set bit of U, limited to what the compilers and linker were seen to write: data inside a contribution 8, initialized data at a contribution boundary 16, BSS 32, code 16 (or the object's flag, if higher; MASM `page` gives 4096). The gap fits if it is less than A and the bytes are fill-valued. No finding. Padding is calculated and shown. An exact fit (gap 0) proves the size cannot be larger. It does not prove that the object uses all of it. For code, the end is judged by decoding the last instruction: a function ending `C2 04 00` (`ret 4`) ends on that `00`, which is part of the instruction and not fill.

- **Example.** Alignment read from the neighbour's object section:

  | X | N | U | Gap | A | Bytes | Result |
  |---|---|---|---|---|---|---|
  | 0x403040 | 8 | 0x403048 | 0 | 8 | | exact fit |
  | 0x403040 | 6 | 0x403048 | 2 | 8 | `00 00` | fits, padding 2 |
  | 0x403041 | 1 | 0x403044 | 2 | 4 | `00 00` | fits, padding 2 |
  | 0x401000 | 0x1D | 0x401020 | 3 | 16 | `90 90 90` | fits, padding 3 |
  | 0x403040 | 6 | 0x403048 | 2 | 8 | `12 34` | not fill: A47 |
  | 0x403040 | 4 | 0x403060 | 28 | 16 | zeros | too big: A47 |
  | 0x403042 | 2 | 0x403045 | 1 | 1 | `00` | odd neighbour, no alignment explains it: A47 |
  | 0x401100 | 6 | 0x401110 | 10 | 16 | `90` x10 | fits, padding 10. The function is `33 C0 40 C2 04 00`; its last instruction decodes as `ret 4`, so the final `00` is part of it, not fill, and the row settles |
- **Observable.** The table, as a data-driven test.
- **Severity.** FALSE-DIFFERENCE.
- **Source.** Linker, experiments X1, X2 and X13 for alignments and fill bytes.

### A47. A gap that alignment cannot explain is a finding
If the gap bytes are non-fill: real unmapped data, with range. If fill-valued but too large: the extent may be understated or a symbol is missing, given as a range of possible sizes.

- **Example.** `_a` at `0x403040`, N=4, next at `0x403060`, all zeros: "28-byte gap exceeds alignment 16; `_a` could be 4 to 32 bytes". With `01 00 00 00` at `0x403044`: "unmapped non-fill bytes at [0x403044,0x403048)". With the next item at `0x403050` instead, the 12-byte gap is less than 16 and fits.
- **Observable.** Finding text and the size range.
- **Severity.** MISSED-WARNING.
- **Source.** Product requirement.

### A48. A neighbour inside the extent is a finding
The two are shown as overlapping, with neither silently clipped, and both are marked not proved. A size-less label such as `$L1234` inside a function neither bounds it nor overlaps it. A symbol that is a reviewed view of its owner is part of the owner and is not a finding, and it is not listed as missing. A reviewed view may state a size.

- **Example.** `_t` at `0x403040`, N=16, `_u` at `0x403048`, N=4: "`_u` starts 8 bytes into `_t`". If `_u` is a reviewed view of `_t`: no finding, `_u` is part of `_t`. `$L1234` at `0x401105` inside `_foo2 [0x401100,0x401140)`: no finding, and `_foo2`'s size does not change.
- **Observable.** Finding; `_foo2`'s row unaffected.
- **Severity.** WRONG-LOCATION.
- **Source.** Reasoned. objdiff also skips `$L` labels when inferring sizes.

### A49. End of section is a limit, and how strong depends on the zone
VirtualSize is an exact end for a section's last contribution. A symbol may not go past it. The raw end of `.data` is only an upper limit for initialized data.

- **Example.** `.text` ends `0x401C34`. Last thunk at `0x401C2E`, N=6: exact, proved. N=8: "runs 2 bytes past section end". `.data`: last BSS symbol at `0x405300`, N=`0x40`, ends at `0x405340`: good. `_tail` at `0x403390`, no size, no later symbol in the initialized part, BSS start unstated: unknown, "at most 0x70 bytes".
- **Observable.** States and finding.
- **Severity.** MISSED-WARNING.
- **Source.** PE spec; Linker, experiment X12 for VirtualSize being exact.

### A50. BSS symbols have a position and size, and no bytes to compare
Comparison covers position and size only. The result is labelled "no bytes", never counted as a byte match. The layout rule (A46) applies, using zero as fill. When the rebuilt symbol is smaller and the rest of the left extent is less than the alignment, the row reads like initialized data does: not a difference, 100%. The alignment of BSS comes from the object; commons align by size (1 gives 1, 2 to 4 give 4, 5 to 8 give 8, 9 to 16 give 16, 17 and up give 32).

- **Example.** `_g_buf` at `0x403800`, next at `0x403C00`, so left is `0x400`. Rebuilt `_g_buf` is `0x300`: "size differs by 0x100". Equal sizes: "position and size agree; no bytes". `_g_ptr` rebuilt as 4 bytes, next symbol 8 bytes up on the left: the 4 left bytes are under alignment 8, so the row reads 100%, matched, not 50%, differing. The score (A63) puts these in a separate count.
- **Observable.** Label and the separate count.
- **Severity.** FALSE-MATCH.
- **Source.** PE spec and X8 for common symbols.

### A51. A stated size is checked against real bytes
Stated excess that is fill and ends aligned is not a difference after data, or after code whose size was not recorded. Code with a recorded size has its own rule: fill inside the recorded size still counts against the score, and the row suggests the shorter size. The one exception is `CC` after the last instruction, which is never scored (B30). Stated excess that contains real bytes is a difference. A stated code size that ends inside an instruction is wrong.

- **Example.** `_foo` stated `0x20`, rebuilt `0x1D`, left bytes at `+0x1D` are `90 90 90`: not 100, the 3 bytes of fill inside the stated size are charged, and the row suggests size `0x1D`. The same bytes after data, or after code with no recorded size: not a difference. Same but left `C3 90 90`: "rebuilt is shorter; left has real byte at +0x1D". Function ends `C2 08 00` at `0x40101A`, stated N=`0x1C`: "size ends inside an instruction at 0x40101C".
- **Observable.** Row status and note.
- **Severity.** FALSE-DIFFERENCE.
- **Source.** Reasoned.

### A52. Data is compared by position, and what was not compared is stated
Rebuilt bytes are laid over the left starting at X. Each byte is equal, different, or a reference field (A61). Rebuilt running past the limit is a finding. Left bytes past rebuilt's end are checked by A46. A partial comparison is never called a full match.

- **Example.** Left `_t` at `0x403040`, inferred 16 (next at `0x403050`). Rebuilt 8. Gap of 8 is not less than A=8. Zeros: "8 bytes match; rebuilt ends 8 bytes before neighbour; extent not proved; [0x403048,0x403050) not compared". Non-zero there: difference. Rebuilt 24: "rebuilt runs 8 bytes into next symbol at 0x403050".
- **Observable.** Status words and the not-compared range.
- **Severity.** FALSE-MATCH.
- **Source.** Product requirement.

### A53. Proving a guess requires evidence from a separate source
Two guesses agreeing is still a guess. Matching bytes prove the bytes, not the end. Status is recalculated every run.

- **Example.**

  | Start | Added evidence | Result |
  |---|---|---|
  | Inferred 8 (data) | Rebuilt data COMDAT section is 8, bytes equal, layout fits | Proved |
  | Inferred 16 (code) | Rebuilt code COMDAT section is 16, bytes equal | Inferred: the COMDAT's raw size includes trailing `90` fill |
  | Inferred 8 | Rebuilt object's next symbol is 8 bytes on | Inferred |
  | Inferred 8 | 8 bytes equal | Inferred |
  | Stated 8 | Debug type size 8, bytes equal | Proved |
  | Stated 8 | Layout fits only | Row settles to `matched`, no score changes; extent is still inferred (A45) |
  | Proved 8 | Rebuilt now 12 | Difference; no longer proved |
  | Any | Exes byte-identical | Verdict identical; extent state unchanged |
- **Observable.** State after each scenario.
- **Severity.** FALSE-MATCH.
- **Source.** Reasoned.

### A54. Uncertainty is always shown, and warnings that need action are never buried
Quiet uncertainty can be summarized. A warning that needs action is listed individually, comes first, and is not removed by filters, masks or collapsed groups. A result that depends on an unproved extent has the marker on its own row.

- **Example.** 3,000 inferred symbols with good fits and 2 neighbour-inside-extent findings: top of the report shows the 2 by name, then "3,000 inferred extents; no action needed". A filter set to "differences only" still shows "2 warnings need action".
- **Observable.** Order; count present under every filter.
- **Severity.** MISSED-WARNING.
- **Source.** Product requirement.

---

# Part 5. Linked comparison

### A55. Every differing byte has one class, and class counts sum to the total
Byte classes: `header`, `timestamp`, `checksum`, `code`, `data`, `fill`, `tail`, `imports`, `relocations`, `resources`, `debug`, `certificate`, `overlay`. Structural findings have no byte count: `order`, `placement`, `missing`, `extra`, `length`.

**Implementation limit.** These byte classes do not exist; the tool has different To do classes.

- **Example.** Differences at `0xE8–0xEB`, `0x138–0x13B`, `0x405`: total 9 = timestamp 4 + checksum 4 + code 1.
- **Observable.** Sum of classes equals a separate `cmp -l | wc -l` when lengths match.
- **Severity.** MISSED-WARNING.
- **Source.** Reasoned.

### A56. Code and data differences show the thing, the place and both values
Code: function, VA on each side, offset, both instruction forms. Data: symbol or contribution, offset, both byte runs, field if relevant.

- **Example.** `_foo+5`, VA `0x401005`, file `0x405`: left `8B 45 08`, right `8B 4D 08`. `_g_speed+0`, VA `0x403038`: left `00 00 80 3F`, right `00 00 00 40`.
- **Observable.** Each of those values in the row.
- **Severity.** WRONG-LOCATION.
- **Source.** Reasoned.

### A57. Timestamps are known fields, recognized by location
They are class `timestamp` wherever they are defined to be, and only there. The same 4 bytes elsewhere are data. In real VC6 output resource and import stamps are always 0. The NB10 debug record also has an age, which can change between links of the same PDB (NB10 age at `0x204C` in F), and a signature, which changes only when a new PDB is created.

- **Example.** F: COFF `0xE8`, debug directory `0x1224`, NB10 record `0x2048`, resource root `0x1C04`, and every other resource directory +4; also export directory +4 and import directory +4 if present. Two builds differing only there: "not identical; only timestamps differ". `.data` containing the same 4 bytes as the COFF stamp: a difference there is `data`.
- **Observable.** Class per location.
- **Severity.** FALSE-DIFFERENCE.
- **Source.** PE spec; Linker, experiment X11 for which vary.

### A58. The checksum follows from the rest
Stored at `0x138`. Stored 0 means not set. Otherwise recompute both sides: add little-endian 16-bit words, skipping the field, folding carries, then add the file length (`MapFileAndCheckSum` is a separate oracle). A difference where both stored values equal their recomputed values is a consequence. A stored value that fails its recompute is a separate finding. A shipped original can fail its own recompute, for example after a post-link tool changed the file without updating the checksum. The finding then fires on the left side.

- **Example.** Words `0x1234`, `0xFFFF`, length 4: `0x11233`, fold `0x1234`, add 4, `0x1238`. Files differ at `0x405`, stored checksums differ and each equals its recompute: "checksum differs as a consequence". Stored 0 on both: no finding. Right stored value wrong: "right checksum is stale".
- **Observable.** Labels; agreement with the Windows API.
- **Severity.** FALSE-DIFFERENCE.
- **Source.** PE spec (location); Linker, sure (algorithm).

### A59. Causes are listed first, consequences are counted, and neither hides the other
A consequence is a difference fully explained by a shift, proved field by field (A61). Raw totals are still shown. A real change in moved code is still a cause. Alignment may absorb a change with no consequences.

- **Example.** Variant of F. `_foo` is `0x20` and fills the space up to `_bar`. Right's `_foo` gains one byte at +0x1C. Next 16-aligned start: `_bar` moves `0x401020` to `0x401030`, everything after moves by `0x10`.
  - `_baz` calling `_bar`: the call field ends at `0x401045` on the left and `0x401055` on the right, and reads `DB FF FF FF` on both sides. Both moved, so the bytes are the same.
  - `_baz` calling `_foo`, at a second call site whose field ends at `0x401049` on the left and `0x401059` on the right: left `B7 FF FF FF`, right `A7 FF FF FF`. `_foo` did not move, so the offsets differ. Same target, a consequence.
  - Vtable entry at `0x402100`: left `20 10 40 00`, right `30 10 40 00`. A consequence.

  Report: "1 cause: `_foo` +0x1C; 2,314 bytes differ as consequences". If `_bar` also differs at +5: 2 causes. Absorption: `_foo` `0x1D` to `0x1E`: `_bar` does not move, fill goes from 3 bytes to 2, 1 cause, no consequences.
- **Observable.** Cause count; total raw count alongside it.
- **Severity.** FALSE-MATCH.
- **Source.** Reasoned.

### A60. Section-level shifts and settings are single causes
Growth past a page, or a different FileAlignment, changes many fields. Each traces to one cause.

- **Example.** Variant: left `.text` VirtualSize `0xFFC`, right `0x1004`. Right `.rdata` VA `0x3000`, `.data` `0x4000`, `.rsrc` `0x7000`, `.reloc` `0x8000`, SizeOfImage `0x9000`, directories +`0x1000`, raw pointers +`0x200`. Report: "1 cause: `.text` grew 8 bytes past a page". FileAlignment: left `0x1000` (VC6 default), right `0x200`: "1 cause: FileAlignment at 0x11C differs"; raw pointers and length are consequences and memory contents compare equal.
- **Observable.** One cause row; the rest listed as consequences.
- **Severity.** FALSE-DIFFERENCE.
- **Source.** PE spec; Linker, documented (KB Q235956).

### A61. What proves a rebuilt relocation field equals the original's
Looking at the 4 bytes proves nothing when layouts may differ. Proof takes these steps, all required:

1. The rebuilt object's relocation identifies the target: object, section, symbol, offset.
2. The target section's base in the rebuilt exe is known, from a MAP public in that same section at a known object offset, or from a unique match of the whole object section's bytes, fields ignored.
3. The rebuilt field value equals base + offset + addend (relative: minus field + 4).
4. The left value falls in the paired contribution and identifies the same target: a decorated name match, or equal offset with the bytes before it proved equal (A42).
5. Target bytes are compared. A mismatch there is a data difference at the target. The field itself is still "same target".

Any step failing gives "not proved", and the failed step is given. Import targets use A66 instead. A body match alone proves nothing: in real output many bodies are identical once relocated fields are blanked, so the field targets must match too.

**Implementation limit.** The failed step is not given.

- **Example.** Target `$SG1234`, not in the MAP.
  - Left field `0x401026`: `C0 20 40 00`. `main.obj .rdata` at `0x4020A0`, offset `0x20`.
  - Rebuilt object: DIR32 to `$SG1234`, at `.rdata+0x20`.
  - Right MAP: `_g_name` at `0x4020B0`, `.rdata+0`, so base `0x4020B0`.
  - Right field: `D0 20 40 00` = base + `0x20`. Both targets read `abc\0`.
  - Result: proved, and the numeric difference of `0x10` is a consequence.

  Variants: left `abd\0`: field same target, data difference at target. Right field `C0 20 40 00` because the rebuilt relocation goes to `.rdata+0x10`: 4 bytes equal, **targets differ**, reported as a difference. Target section has no MAP public and is `00 00 00 00`, found in many places: not proved at step 2.
- **Observable.** Status and failed step for each variant.
- **Severity.** FALSE-MATCH.
- **Source.** Reasoned.

### A62. What is still "not proved"
Never scored as matching:
- a field failing A61,
- bytes past a compared range (A52),
- unmapped bytes (A37),
- an object module with no rebuilt object (A39),
- symbols in a neighbour-inside-extent finding (A48),
- anything that only a MAP with a mismatched timestamp could identify, because that MAP is rejected and gives no names (A33),
- a linked comparison with no right MAP, beyond its byte-level results.

Masked bytes and BSS are counted separately, also outside "matching".

- **Example.** Module of 1,000 bytes: 900 proved equal, 40 field bytes not proved, 60 masked. Reported: 900 equal, 40 not proved, 60 masked, and the module is not called matching.
- **Observable.** Status counts per module.
- **Severity.** FALSE-MATCH.
- **Source.** Reasoned.

### A63. Scores add up and never round to a false 100
Equal + different + not proved + masked = bytes considered, and BSS is outside the sum. 100% appears only when nothing else is in the sum. A file-level 100% appears only with the identical verdict. Linked mode reports raw file equality across the whole file. Decompilation progress counts project units. Library units have separate totals.

- **Example.** 7,340,032-byte exe with 1 differing byte: 99.99998638%. Rounded to two places it would read 100.00; the display must be "99.9999%" or "1 byte differs". Module of 1,000 from A62: 90.0%.
- **Observable.** Sum check; a test at 1 byte in 7 MB.
- **Severity.** FALSE-MATCH.
- **Source.** Reasoned.

### A64. Order differences are one finding, not a section of differences
Same contributions in a different sequence: shown as both orders and first divergence.

- **Example.** Left: `main.obj` `0x401000`, `util.obj` `0x401040`, sizes `0x40`, `0x60`. Right: `util.obj` `0x401000`, `main.obj` `0x401060`. Report: "order differs: `util.obj` before `main.obj`", 1 cause, field differences as consequences, with function bodies compared across the move.
- **Observable.** One cause; both orders listed.
- **Severity.** FALSE-DIFFERENCE.
- **Source.** Reasoned.

### A65. Placement, missing and extra are reported as such
Placement: the same thing in another section or zone. Missing: on the left only. Extra: on the right only. Neighbours moved by these are consequences.

- **Example.** `_g_table`: left `.rdata` `0x402100`, right `.data` `0x403100`, bytes equal: "placement: read-only on left, writable on right". `extra.obj .text`, `0x60` bytes at `0x401800`, not on the right: "missing, 0x60 bytes". `_debug_log` in the right MAP, not mapped: "extra in `main.obj`".
- **Observable.** Class names; neighbours not listed as causes.
- **Severity.** WRONG-LOCATION.
- **Source.** Reasoned.

### A66. Imports are compared by DLL and function, not slot address
An IAT slot's identity is (DLL, name or ordinal), from each side's own tables. So a call through a different slot address can be proved equal with no MAP. Report separately: DLL order, function order, hints, by-name against by-ordinal, missing, extra, bound state. A function-order difference alone is weak evidence of a different import library, because library order alone can cause it; a hint difference is the better sign.

- **Example.** Left `FF 15 04 20 40 00`, slot `0x402004` = KERNEL32.GetTickCount. Right `FF 15 00 20 40 00`, slot `0x402000` = KERNEL32.GetTickCount. Same function: consequence of "function order differs in KERNEL32". Hint left `7D 00`, right `80 00`, same name: "hint differs", which suggests a different import library. Left bound: directory stamp non-zero and IAT contains addresses, right not: 1 cause, "left is bound".
- **Observable.** Status of the call site; separate rows for each listed item.
- **Severity.** FALSE-DIFFERENCE.
- **Source.** PE spec; Reasoned.

### A67. Relocation differences trace to a cause
One side stripped is one cause. Entries that moved with their fields are consequences. An entry with no field on the other side is its own finding.

- **Example.** Left Characteristics `0x010F`, no `.reloc`. Right `0x010E` with `.reloc`: "1 cause: right has a relocation table (`/FIXED` differs)". NumberOfSections, SizeOfImage, section table and length are consequences. Both present, right has `0x3022` for left's `0x3012` after a `+0x10` shift: consequence. Right has an extra entry at a field not present on the left: its own finding.
- **Observable.** Cause count.
- **Severity.** FALSE-DIFFERENCE.
- **Source.** PE spec; Linker, documented.

### A68. Resource differences are reported by path
Path (type, name, language), then offset within the resource. Leaf address changes caused by earlier growth are consequences. Directory timestamps are `timestamp`.

- **Example.** (`RT_ICON`=3, 1, 1033) right is `0x10` longer: cause. (`RT_VERSION`=16, 1, 1033) leaf `0x60C0` on left, `0x60D0` on right, bytes equal: consequence. Byte differs at +0x34 in version data: "(16, 1, 1033) +0x34", with file offset alongside.
- **Observable.** Path in row.
- **Severity.** WRONG-LOCATION.
- **Source.** PE spec.

### A69. `.CRT$XCU` slots inside a mapped contribution are links, by position
Slot k on the left pairs with slot k on the right, so the initializer functions they point at are reached and compared. This applies in whole-image and linked modes, whatever their names and whether or not the MAP lists them. It applies inside one mapped contribution only, and only when both sides have the same number of slots. It never pairs across a whole group: a group can contain many more slots on one side than on the other. Counts that differ mean nothing is paired, and the contribution is reported as a count mismatch. A pair is proved only when the body and its field targets match (A61). Only `.CRT$XCU` is a link source; other `.CRT$X??` tables are compared as plain data. Slots outside a mapped contribution are not links. They are unmapped bytes (A37). If the mapping has no `.CRT$XCU` contribution, every slot is unmapped. A zero slot is no link (A26). Not every `_$E` function is reached by a slot.

**Implementation limit.** The slot count finding does not exist.

- **Example.** Left `init.obj .CRT$XCU` at `0x403004`: `0x401200`, `0x401230`, `0x401260`. Rebuilt object: 12 bytes, DIR32 to `_$E12`, `_$E15`, `_$E18`. Pairs: `0x401200`↔`_$E12`, `0x401230`↔`_$E15`, `0x401260`↔`_$E18`. `_$E15` differs at +4: reported at that function, "reached by slot 1 of `init.obj .CRT$XCU`". Rebuilt has only 2 slots: nothing is paired, and the contribution reads "slot count differs: 3 against 2". Slot value `0x40FFFF`: past SizeOfImage, a finding. An initializer not in the right MAP still gets a row, with its address and how it was reached.
- **Observable.** Row per slot; count of initializers reached equals count of non-zero slots.
- **Severity.** MISSED-WARNING.
- **Source.** Linker, documented for the table; X9.

### A70. The modes are different questions, and missing inputs limit answers without blocking them
Whole-image mode reports measured coverage for the supplied inputs. Whole-image mode never yields "identical". Linked mode gives the file verdict. Post-link differences such as overlays, certificates and bound imports are reported separately and still count toward the raw file verdict. All symbols matching says nothing about order, placement, headers or padding. With no MAP, the verdict and byte report still work; names, order and A61 proofs are declined, each with a stated reason. A non-PE or non-i386 file still gets the byte verdict.

- **Example.** Whole-image: all green. Linked: `util.obj` and `main.obj` swapped: not identical, 1 order cause. No right MAP: "not identical; 4 bytes differ at 0x405...; names and field proofs unavailable: no MAP". Machine `0x8664` at `0xE4`: byte verdict plus "structure not analysed: not i386".
- **Observable.** Each output; no exit without a verdict when both files were readable.
- **Severity.** REFUSAL.
- **Source.** Reasoned.

---

# Experiments

These recipes use the VC6 tools `cl`, `link`, `lib`, `dumpbin`, `rc` and `ml`. Compile with `cl /nologo /c`. Use `/MAP:t.map` and `/OUT:t.exe` on each link. Repeat with the flags relevant to the image being studied.

**X1. Code fill.** Input: `a.c` with `int a1(int x){return x+1;} int a2(int x){return x*3;} int b1(int); int main(void){return a1(1)+a2(2)+b1(3);}`; `b.c` with `int b1(int x){return x-1;}`. Commands: `cl /O2 a.c b.c`, then `link /INCREMENTAL:NO a.obj b.obj`; repeat with `/Gy`, with `/Od`, and with `/INCREMENTAL:YES`. Look for: bytes between `_a1` and `_a2` in `dumpbin /rawdata /section:.text a.obj` (compiler's); bytes between end of `a.obj`'s `.text` and `_b1` in `t.exe` (linker's); bytes from VirtualSize to raw end of `.text`.

**X2. Data fill.** Input: `char c1 = 1;` in `a.c`, `double d1 = 2.0;` in `b.c`, plus `const char c2 = 3;`, `const double d2 = 4.0;`. Command: `link /INCREMENTAL:NO a.obj b.obj`. Look for: gap bytes in `.data` and `.rdata`; tail bytes past VirtualSize.

**X3. Section order and merges.** Input: X1 plus a global C++ object with a constructor and a `.res`. Commands: link with `/OPT:REF`, `/OPT:NOREF`, `/DEBUG`, `/RELEASE`, static and DLL CRT. Look for: `dumpbin /headers` order; whether `.idata` exists; where `.CRT`, `.xdata`, `.bss` land; MAP group table order, including whether `.idata$5` comes first in `.rdata`.

**X4. Link order.** Input: `a.c`, `b.c`, library `l.lib` with members `m1.obj`, `m2.obj`, where `m1` calls `m2` and `a.c` calls `m1`. Commands: `link a.obj b.obj l.lib`, then `link b.obj a.obj l.lib`, then swap object in a library order. Look for: contribution order in `.text`, `.data`, `.rdata`; whether all groups follow one object order; where objects in libraries go relative to objects.

**X5. COMDAT survivor.** Input: `inline int f(){return VALUE;}` in a shared header, plus a caller, in `a.cpp` built with `/DVALUE=1` and `b.cpp` with `/DVALUE=2`, using `/Gy`. Commands: `link a.obj b.obj`, then `link b.obj a.obj`. Look for: which body survives, MAP's object column, its position, and any warning.

**X6. Identical folding.** Input: two `/Gy` functions with the same body in `a.c`; two more in `b.c`; two identical `const` tables via `__declspec(selectany)`. Commands: link with `/OPT:REF`, `/OPT:REF,ICF`, `/OPT:NOICF`, and no `/OPT`. Look for: `/VERBOSE` output; one address or two in `t.exe`; both names in the MAP; which object is named; whether read-only data folds.

**X7. MAP contents.** Input: `static` function, `static` data, string literals, `switch` with a jump table, `try`/`catch` with `/GX`, global object with constructor, a tentative `int g;` in C, an import via thunk and one via `dllimport`. Command: `link /MAP`. Look for: is there a "Static symbols" heading; are static data, `$SG`, `$L`, `$T`, `_$E`, `__ehfuncinfo$`, `__unwindfunclet$` listed; meaning of `f` and `i`; how imports and absolute symbols appear.

**X8. BSS and commons.** Input: `int zi[1000];` in C (common), `static char s[4096];`, `int z = 0;`, `char big[8192] = {0};`, a trailing `int last = 1;` in `.data`. Command: `link /INCREMENTAL:NO`. Look for: which go to `.bss`; `.data` raw against VirtualSize; whether trailing zeros are trimmed from the raw data; the order commons are allocated in; whether initialized data ever follows BSS.

**X9. Static initializer slots.** Input: `a.cpp` with three globals with constructors, plus a destructor; `b.cpp` with one. Commands: `cl /O2`, `link /INCREMENTAL:NO`, repeat `/INCREMENTAL:YES`. Look for: `.CRT$XCU` slot count and order against definition order; zero slots; `_$E` names; slots per object against group length in the MAP.

**X10. Imports and thunks.** Input: calls to `GetTickCount` and `ExitProcess` undecorated, a `dllimport` call to `MessageBoxA`. Command: `link kernel32.lib user32.lib`; reverse library order. Look for: `FF 25` thunk position and spacing; DLL and function order in the IAT; where the IAT sits; hint values; pad bytes; whether import library version changes hints.

**X11. What varies between links.** Input: X1. Commands: link twice, a minute apart, to `t1.exe` and `t2.exe`; with `/DEBUG`; with `/RELEASE`; with a `.res`. Look for: `cmp -l t1.exe t2.exe`. Every differing offset is a candidate for A57. Expect the COFF stamp, debug stamps, NB10 signature, checksum.

**X12. VirtualSize exactness.** Input: X1 and X2. Command: `dumpbin /headers`. Look for: VirtualSize equal to the end of the last MAP group in each section, unrounded.

**X13. Object alignment.** Input: functions at `/O1`, `/O2`, `/Od`, with and without `/Gy`; data of `char`, `int`, `double`, a struct of doubles; strings. Command: `dumpbin /headers a.obj`. Look for: alignment on `.text`, `.data`, `.rdata`, `.bss`, COMDAT sections. See A46 for how alignment affects the gap.

**X14. Group sort.** Input: `#pragma data_seg` with `.foo$b`, `.foo$B`, `.foo$a`, `.foo`; `#pragma comment(linker, "/merge:.foo=.data")`. Command: link. Look for: MAP group order; case sensitivity; whether `.foo` with no `$` sorts first; where merged groups sit relative to `.data` and `.bss`.

**X15. Incremental form.** Input: X1. Command: `link /INCREMENTAL:YES`, then edit and relink. Look for: `E9` table at start of `.text`, MAP's `@ILT+` lines, padding bytes between functions and between data items, whether call sites go through the table.

**X16. Resources.** Input: `.rc` with an icon, a version block and a named resource. Commands: `rc`, then link twice, a minute apart. Look for: `.rsrc` directory stamps and whether they vary; `.rsrc$01`, `.rsrc$02` in the MAP; sort order of names.

**X17. EH and RTTI.** Input: `try`/`catch` and a destructor with `/GX`; a virtual class with `/GR`; a `__try`/`__except`. Command: link. Look for: where `.xdata$x`, RTTI and scope tables land; FuncInfo magic; which names the MAP lists; whether directory 3 is still empty.

**X18. Unmapped debug data.** Input: X1. Commands: `link /DEBUG`, `/DEBUG /DEBUGTYPE:COFF`, `/DEBUG /PDB:NONE`, `/RELEASE`. Look for: debug directory location and entry types; data positions relative to section ends; PointerToSymbolTable; what follows them.

**X19. Rich block.** Input: X1. Commands: link with each VC5 and VC6 service pack on hand; add a `.c` compiled by another compiler version. Look for: `DanS`...`Rich` between stub and PE header; which linkers write it; whether it changes with the object set; whether e_lfanew moves.

---

# Sources

- Microsoft PE Format: learn.microsoft.com/en-us/windows/win32/debug/pe-format
- VC6 linker docs (learn.microsoft.com, previous-versions/visualstudio/visual-studio-6.0): `/OPT` aa278533, `/MAP` aa278391, `/INCREMENTAL` aa278370, `/MERGE` aa278400
- KB Q235956: `/OPT:WIN98` default, 4K file alignment in VC6
- Matt Pietrek, "An In-Depth Look into the Win32 PE File Format, Part 2": frame-based x86 EH, VC6 omitting `.reloc`, `/DEBUGTYPE:COFF`, NB10
- Microsoft, "CRT Initialization" and `_initterm` reference
- objdiff v3.8.3 `objdiff-core/src/obj/read.rs`, as an outside reference for size inference
