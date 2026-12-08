# Model B: how comparison should work

Rules for comparing one original symbol with its rebuilt counterpart, pairing symbols and aggregating results. The examples use x86, COFF and PE. The scoring examples also refer to objdiff v3.8.3.

## Conventions

**Sides.** Left is the original (PE32 plus mapping project). Right is the rebuilt COFF object.

**Field.** The bytes a relocation fills. On the right a field comes from a COFF relocation record. On the left it comes from a mapping REFERENCE. `<DIR32 x>` means a 4-byte field that contains the absolute address of `x`. `<REL32 x>` means a 4-byte field that contains the address of `x` relative to the end of the field.

**Target.** What a field points to: a symbol plus an addend.

**Numbered name.** `$L…`, `$T…`, `$S…`, `$SG…`, `$E…`, `_$E…`, `??_C@…`, `__real@…`. The spelling varies between builds. The hash letters in `??_C@` examples below are made up.

**Named.** Any other decorated name, such as `?g@@YAHH@Z` or `_total`.

**Rows.** An instruction row is one line of the side-by-side diff. A symbol row is one line of the report. States are defined in B54: `matched`, `masked`, `differing`, `not proved`, `left-only`, `right-only`, `ambiguous`, `not compared`, `failed`.

**Left addresses.** Image base 0x00400000, `.text` at 0x00401000, unless stated.

**objdiff paths.** Relative to `objdiff-core/src/` at v3.8.3. `report.rs` alone means `objdiff-cli/src/cmd/report.rs`. objdiff's "target" is the original (left) and its "base" is the rebuilt (right).

### Fixture F

`int f(int a)`, 22 bytes, 9 instructions. Mapping: `?f@@YAHH@Z` at 0x401000, `?g@@YAHH@Z` at 0x401100, `_total` at 0x451230, references at 0x401008 and 0x401010.

```
off  left bytes        right bytes       disassembly
00   55                55                push ebp
01   8B EC             8B EC             mov  ebp,esp
03   8B 45 08          8B 45 08          mov  eax,[ebp+8]
06   50                50                push eax
07   E8 F4 00 00 00    E8 00 00 00 00    call ?g@@YAHH@Z      field at +08, REL32
0C   83 C4 04          83 C4 04          add  esp,4
0F   A3 30 12 45 00    A3 00 00 00 00    mov  [_total],eax    field at +10, DIR32
14   5D                5D                pop  ebp
15   C3                C3                ret
```

### Fixture S

A switch with a jump table at the end of the function, 0x30 bytes, 12 instructions and 3 table entries.

```
off  bytes                   disassembly
00   8B 45 08                mov  eax,[ebp+8]
03   83 F8 02                cmp  eax,2
06   77 19                   ja   21
08   FF 24 85 <DIR32 table>  jmp  dword ptr [eax*4+table]     field at +0B
0F   B8 0A 00 00 00          mov  eax,0Ah      case 0
14   C3                      ret
15   B8 14 00 00 00          mov  eax,14h      case 1
1A   C3                      ret
1B   B8 1E 00 00 00          mov  eax,1Eh      case 2
20   C3                      ret
21   33 C0                   xor  eax,eax      default
23   C3                      ret
24   <DIR32 +0F>             table entry 0
28   <DIR32 +15>             table entry 1
2C   <DIR32 +1B>             table entry 2
```

At 0x401000 the left bytes are `FF 24 85 24 10 40 00` and the table is `0F 10 40 00`, `15 10 40 00`, `1B 10 40 00`. On the right the labels are `$L…` symbols whose numbers differ from anything on the left.

---

# Part 1. Code comparison

### B1. What makes two functions equal

Leaving out calculated fill (B30), two functions are equal when all of these are true:

- The code has the same length.
- Every byte outside a field is the same.
- Fields sit at the same offsets with the same width and kind.
- Each pair of fields points at the same target with the same addend.

Similar text, similar behaviour and a high score never make two functions equal.

**Example.** Fixture F. Left has `F4 00 00 00` and `30 12 45 00` where right has zeros. Those bytes are fields, so they are compared by target. Everything else is the same. Expected: `matched`, 100, 9 unflagged rows.

**Observable.** Symbol state, percent, and no flagged instruction row.
**Severity.** FALSE-MATCH. **Source.** COFF fact; reasoned from the goal of byte-exact output.

### B2. A left field is read from its bytes, then checked against the reference

The left target comes from the bytes: the value for DIR32, next instruction address plus value for REL32. The reference identifies the symbol, and the difference is the addend. If that addend falls outside the named symbol's extent, the mapping and the bytes disagree and the field is not proved.

**Example.** F at 0x401007: `E8 F4 00 00 00` has next address 0x40100C and resolves to 0x401100, which is `?g@@YAHH@Z`, addend 0. Now let the mapping say the field points at `?h@@YAHH@Z` at 0x401200 and let the rebuilt call `?h@@YAHH@Z` too. The names agree but the bytes say 0x401100. Expected: `not proved`, with a warning that gives 0x401008, 0x401100 and 0x401200. The state is not `matched`.

**Observable.** State and warning text.
**Severity.** FALSE-MATCH. **Source.** x86 fact; reasoned.

### B3. Alignment includes every instruction in order; an insertion costs one row

Every instruction of each side appears in exactly one row, in address order, with no crossing. One inserted instruction gives one right-only row. Nothing after it turns different.

**Example.** F with `51` (`push ecx`) inserted on the right at offset 0C. Expected: 10 rows, 9 unflagged and 1 right-only. Right offsets after the insertion are one higher. State `differing`.

**Observable.** Count rows by side: 9 left instructions, 10 right instructions, 9 pairs, no flagged pair.
**Severity.** WRONG-LOCATION. **Source.** objdiff (`diff/code.rs:171-224`); reasoned.

### B4. Deletions mirror insertions, and fully equal pairs win over same-mnemonic pairs

When several same-mnemonic instructions could pair, the alignment must prefer pairs that are fully equal.

**Example.**
```
left                      right
8B 45 08  mov eax,[ebp+8]
8B 4D 0C  mov ecx,[ebp+0Ch]    8B 4D 0C  mov ecx,[ebp+0Ch]
8B 55 10  mov edx,[ebp+10h]    8B 55 10  mov edx,[ebp+10h]
C3        ret                  C3        ret
```
Expected: `mov eax` left-only, then 3 unflagged rows. objdiff aligns on mnemonics alone (`diff/code.rs:175-177`), so it pairs `eax` with `ecx` and `ecx` with `edx` and reports `mov edx` as deleted: 112/400, 72.0%. The right answer costs 100/400, 75.0%.

**Observable.** Which instruction is reported as removed.
**Severity.** WRONG-LOCATION. **Source.** objdiff as the floor; reasoned.

### B5. A reorder is a difference, never "moved, so equal"

Two swapped instructions can have the same effect and still not be the same output.

**Example.** Left `8B 45 08`, `8B 4D 0C`. Right `8B 4D 0C`, `8B 45 08`. Expected: `differing`. Either two flagged pairs or one left-only plus one right-only is acceptable; both swapped instructions must be visibly involved. There is no separate swap penalty.

**Observable.** State is not `matched`; percent below 100.
**Severity.** FALSE-MATCH. **Source.** Reasoned.

### B6. Operand comparison flags the exact operand

For a pair with the same mnemonic, only the operands that differ are flagged.

**Example.**

| Left | Right | Flagged |
|---|---|---|
| `8B 45 08` `mov eax,[ebp+8]` | `8B 4D 08` `mov ecx,[ebp+8]` | destination register |
| `83 C4 04` `add esp,4` | `83 C4 08` `add esp,8` | immediate |
| `8B 45 08` `mov eax,[ebp+8]` | `8B 45 0C` `mov eax,[ebp+0Ch]` | displacement |
| `C7 45 FC 00 00 00 00` `mov dword ptr [ebp-4],0` | `66 C7 45 FC 00 00` `mov word ptr [ebp-4],0` | operand size |
| `8B 01` `mov eax,[ecx]` | `8B 41 04` `mov eax,[ecx+4]` | addressing |

**Observable.** The flagged operand is the one in the last column; the other operands are not flagged.
**Severity.** WRONG-LOCATION. **Source.** objdiff (`diff/code.rs:461-515`); x86 fact.

### B7. Same text, different bytes is a real difference

An encoding difference gets its own note on the instruction row. Mapping diagnostics are separate.

Two encodings of one instruction are different output. If the disassembly text is the same, the row must show the bytes and say so. Undecodable bytes are shown as bytes and compared as bytes.

**Example.**

| Left | Right | Text |
|---|---|---|
| `33 C0` | `31 C0` | `xor eax,eax` |
| `8B C3` | `89 D8` | `mov eax,ebx` |
| `83 C0 01` | `05 01 00 00 00` | `add eax,1` |
| `A1 <DIR32 _g>` | `8B 05 <DIR32 _g>` | `mov eax,[_g]` |
| `0F 04` | `0F 0A` | undecodable |

Expected for each: `differing`, percent below 100, reason "same instruction, different encoding" (or "undecodable bytes differ"). objdiff charges 5 when the length differs and 0 when it does not (`diff/code.rs:451-527`), so the first two lines score 100 there.

**Observable.** State, and the bytes visible in the row.
**Severity.** FALSE-MATCH. **Source.** x86 fact; objdiff as the floor.

### B8. A relocated operand and a plain number are never equal

Matching bytes prove nothing when one side has a field and the other has a number. The right side's placeholder zero is especially misleading.

**Example.**

| Left | Right | Expected |
|---|---|---|
| `C7 45 FC 00 00 00 00`, no reference | same bytes, DIR32 on the last four, target `$SG1` | `differing`: original stores 0, rebuilt stores a pointer |
| `68 30 12 45 00`, reference to `_total` | `68 30 12 45 00`, no relocation | `differing`: rebuilt has a fixed number |
| `68 30 12 45 00`, no reference | `68 <DIR32 _total>`, and `_total` is mapped at 0x451230 | `differing`; the reason reads "arithmetic-compatible mapping reference differs; review required" |

Never `matched`. objdiff's report mode treats a left number and a right relocation as equal (`diff/code.rs:303,369`).

**Observable.** State and reason.
**Severity.** FALSE-MATCH. **Source.** COFF fact; reasoned.

### B9. Every field in an instruction counts

One x86 instruction can contain two fields.

**Example.** `C7 05 <DIR32 _g> <DIR32 _h>` is `mov dword ptr [_g],OFFSET _h`, 10 bytes.

- Right `_g`, `_h`: same.
- Right `_g`, `_other`: `differing`, second operand flagged.
- Right `_other`, `_h`: `differing`, first operand flagged.
- Right `C7 05 <DIR32 _g> 00 00 00 00`, no second relocation, left has the second reference: `differing`.

objdiff reads only the first relocation in an instruction (`obj/mod.rs:117-132`, `diff/code.rs:451-452`) and scores the second and fourth cases 100.

**Observable.** State and the flagged operand.
**Severity.** FALSE-MATCH. **Source.** x86 fact; objdiff as the floor.

### B10. Addend and relocation kind are part of the target

**Example.** With `_total` at 0x451230:

- Left `A1 34 12 45 00` is `_total+4`. Right `A1 00 00 00 00`, DIR32 on `_total`, is `_total+0`. Expected: `differing`, reason "+4 against +0".
- Right `A1 04 00 00 00`, DIR32 on `_total`, is `_total+4`. Expected: same.
- `dd OFFSET _f` (DIR32) against an RVA of `_f` (DIR32NB) in the same position. Expected: `differing`, because one contains an address and the other an offset.

**Observable.** State and reason text.
**Severity.** FALSE-MATCH. **Source.** COFF fact.

### B11. Branches inside a function compare by the row they reach

The displacement bytes are not the comparison. The question is whether both branches reach the paired instruction. A relocation whose target falls inside the same function counts as such a branch too.

**Example.** Left:
```
00  85 C0   test eax,eax
02  75 03   jne  07
04  33 C0   xor  eax,eax
06  40      inc  eax
07  C3      ret
```
- Right `75 02` reaches `inc eax`. Expected: the `jne` row is `differing`, reason "reaches `ret` on the left, `inc eax` on the right". Other rows unflagged.
- Right inserts `90` at 04 and uses `75 04`, which still reaches `ret`. Expected: `jne` unflagged, 1 right-only row.
- Right `0F 85 03 00 00 00` reaches `ret`. Expected: `jne` row `differing` under B7, later rows unflagged.

**Observable.** Which row is flagged and why.
**Severity.** FALSE-MATCH when a different target passes; FALSE-DIFFERENCE when a mere shift is flagged. **Source.** objdiff (`diff/code.rs:376-381`); x86 fact.

### B12. Data inside a function is not decoded as instructions

Jump tables and index tables are shown as table rows on both sides. Each side finds them from its own evidence: references on the left, relocations on the right, plus the `jmp [reg*4+table]` operand that points into the function. If the left has no references for a table, the table rows are `not proved` and the code rows still compare.

Reviewed function storage supplies table boundaries for supported layouts. A comparison can still report an unproved index domain or indirect target.

**Example.** Fixture S. Expected: 12 instruction rows, then 3 table rows. The right side's zero bytes never appear as `add [eax],al`. Index tables reached by `0F B6 80 <DIR32 idx>` (`movzx eax,byte ptr [eax+idx]`) appear as byte entries.

**Observable.** Row kinds and count.
**Severity.** FALSE-DIFFERENCE. **Source.** x86 fact; objdiff (`arch/x86.rs:124-172`); reasoned.

### B13. Table entries compare by the row they reach

Compare a jump-table entry by the aligned instruction it reaches. Compare index-table bytes by position. Table comparisons use the evidence in B12. Each differing pair of jump-table entries or index bytes costs 5 points in the function comparison.

**Example.** Fixture S.

- Right table `+0F, +1B, +15`. Expected: entries 1 and 2 `differing`, each stating the instruction it reaches (`mov eax,14h` against `mov eax,1Eh`).
- Right adds `90` in case 0, so all later offsets grow by 1 and the entries become `+0F, +16, +1C`. Expected: entries unflagged, 1 right-only row.
- `$L` numbers on the right all changed. Expected: no effect.
- Index table `00 01 00 02` against `00 01 01 02`. Expected: entry at +2 flagged.

**Observable.** Flagged table entries.
**Severity.** FALSE-MATCH. **Source.** objdiff (`diff/code.rs:376-381`).

### B14. Named targets compare by exact decorated name

Names that demangle alike are not the same name. For a target that the object does not define, the name is all that the right side has. For a named target, the name is enough.

**Example.** F's call field:

- Right `?g@@YAHH@Z`: same.
- Right `?g@@YGHH@Z` (`__stdcall` instead of `__cdecl`): `differing`, reason shows both spellings.
- Right `?g@@YAXH@Z` (returns void): `differing`.

**Observable.** State; both spellings in the reason.
**Severity.** FALSE-MATCH.

### B15. Numbered targets are read through

A numbered link is the same thing as its counterpart when all of these are true over the compared extent:

- The storage kind agrees (code, read-only, writable, uninitialized).
- Bytes outside fields are the same.
- Fields sit at the same offsets.
- Each pair of fields is itself the same thing, by name or by reading through.

The spelling plays no part.

**Example.** Left `68 40 12 45 00`, reference to `$T1234` at 0x451240, bytes `01 00 00 00 02 00 00 00`. Right `68 <DIR32 $T999>`, `$T999` in `.rdata` with the same 8 bytes.

- Expected: same, row unflagged, both names visible.
- Right `$T999` has `03` at +4. Expected: `differing`, reason "`$T1234` and `$T999` differ at +4: 02 against 03".

**Observable.** State, reason with the offset inside the target.
**Severity.** FALSE-MATCH; FALSE-DIFFERENCE if the first case is flagged.

### B16. Same thing, different spelling

**Example.**

- `DD 05` (`fld qword ptr`) to `__real@3ff0000000000000` on the left and `__real@8@3fff8000000000000000` on the right, both `00 00 00 00 00 00 F0 3F`. Expected: same.
- `68` to `??_C@_05AAAA@hello?$AA@` on the left and `??_C@_05BBBB@hello?$AA@` on the right, both `68 65 6C 6C 6F 00`. Expected: same.
- `D9 05` to a float `00 00 80 3F` against `DD 05` to a double 1.0. Expected: `differing`; they are different instructions and different constants.

**Observable.** No flag on the first two; both spellings visible.
**Severity.** FALSE-DIFFERENCE.

### B17. Same name, different thing

A shared spelling proves nothing for numbered names, and a named target is checked against where it belongs.

**Example.**

- `$T12` on both sides, left bytes `01 00 00 00`, right bytes `02 00 00 00`. Expected: `differing`, reason shows both values.
- Left `_counter` is mapped in module `a` at 0x451100. In `b.obj` the right target `_counter` is that object's own static (storage class 3, defined in `.data`). Expected: `differing`, reason "same name; rebuilt's is a static of this object, original's belongs to module a".

**Observable.** State and reason.
**Severity.** FALSE-MATCH. **Source.** COFF fact.

### B18. String constants pointing at different text

The row shows the text. A spelled `??_C@` name cannot stand in for the text, because the name of a long string contains only a prefix of it.

**Example.** `68 <DIR32 ??_C@_05AAAA@hello?$AA@>` against `68 <DIR32 ??_C@_05BBBB@world?$AA@>`. Expected: `differing`, reason shows `"hello"` and `"world"`. Two 80-character strings that share their first 32 characters and differ at character 50: expected `differing`, reason gives the offset.

In objdiff both are COMDAT `.rdata` at offset 0, so `address_eq` calls them equal (`diff/mod.rs:965-979`, `diff/code.rs:330`), and its data-value check does nothing on x86 (`arch/mod.rs:465-472`; `arch/x86.rs` has no override).

**Observable.** State; both texts in the reason.
**Severity.** FALSE-MATCH. **Source.** objdiff as the floor.

### B19. One thing on one side corresponds to one thing on the other

Within one module, numbered pairing must be one-to-one. Equal contents do not excuse a split or a merge.

**Implementation limit.** The one-to-one split check does not exist.

**Example.** Left `68 40 12 45 00` twice, the same constant `"abc\0"` used twice. Right `68 <DIR32 $SG1>` and `68 <DIR32 $SG2>`, both `"abc\0"`. Expected: the second use is `differing`, reason "original uses one constant here, rebuilt has two". The mirror case (two addresses on the left, one symbol on the right) is the same. A module-wide check applies when the two uses are in different functions. The flagged row must be stable: it is the use at the later address.

**Observable.** State of the row that contains the second use.
**Severity.** FALSE-MATCH. **Source.** Reasoned from "a field's own link is not proof".

### B20. Reading through terminates and reports the path

**Implementation limit.** The deep read-through does not exist.

**Example.**

- `$T1: dd OFFSET $T2`, `$T2: dd OFFSET $T1` on both sides. Expected: same, and the comparison ends.
- `$T1 → $T2 → $T3` where `$T3` differs at +8. Expected: `differing`, reason gives the path and the offset.
- A chain that reaches a left address with no mapped symbol. Expected: `not proved`, reason gives the address.
- If an implementation has a depth limit, reaching it gives `not proved`, never same.

**Observable.** The run finishes; state and path in the reason.
**Severity.** FALSE-MATCH. **Source.** Reasoned.

### B21. Identical bodies do not make named targets the same

Reading through is for numbered things. For named targets it would hide real differences.

**Implementation limit.** The note suggesting that you record a fold does not exist. The row itself is `differing`, as written.

**Example.** Left `E8 <REL32 ?a@@YAXXZ>`, right `E8 <REL32 ?b@@YAXXZ>`, both bodies a single `C3`. Expected: `differing`, with the note "bodies are identical; if the linker folded them, record both names at that address". If the mapping lists both names at one address: same.

**Observable.** State and note; the state changes when the alias is recorded.
**Severity.** FALSE-MATCH. **Source.** Reasoned from the linker's identical-code folding; compare decorated targets by B14.

### B22. "Different but equivalent" is a closed list

Only these differences leave the state `matched`, with a note:

1. Field contents themselves (address on the left, placeholder on the right).
2. Numbered spellings where B15 proves the same thing.
3. A weak alias and its default (B49).
4. A relocation against a section symbol plus offset, and one against a named symbol plus addend, that land on the same place (B42).
5. Differing calculated fill after the code (B30).

Everything else is a difference, including semantically equal code.

**Example.** `33 C0` against `B8 00 00 00 00`, `83 C0 01` against `40`, `8B E5 5D` against `C9`. Expected: all `differing`.

**Observable.** A test can assert that no other kind of note appears on a `matched` row.
**Severity.** FALSE-MATCH. **Source.** Reasoned.

### B23. What must never be called equal

A table for copying. Every line must give a state other than `matched`.

| Left | Right | Why |
|---|---|---|
| `33 C0` | `31 C0` | different bytes |
| `E8 <?g@@YAHH@Z>` | `E8 <?g@@YGHH@Z>` | different name |
| `68 <$T1>` bytes `01` | `68 <$T1>` bytes `02` | same name, different thing |
| `68 <"hello">` | `68 <"world">` | different text |
| `C7 05 <_g> <_h>` | `C7 05 <_g> <_other>` | second field |
| `C7 45 FC 00 00 00 00` | same, DIR32 on imm | number against field |
| `A1 <_t+4>` | `A1 <_t+0>` | addend |
| `75 03` to `ret` | `75 02` to `inc eax` | branch target |
| table `+0F,+15,+1B` | table `+0F,+1B,+15` | case dispatch |
| `dd _a, dd _b` | `dd _b, dd _a` | order |
| `<$SG1>`, `<$SG1>` | `<$SG1>`, `<$SG2>` | split constant |
| data `00 00 00 00` | `00 00 00 00` with DIR32 | NULL against pointer |
| not reached | anything | not compared |

**Observable.** State for each line.
**Severity.** FALSE-MATCH. **Source.** Rules above.

---

# Part 2. Scores

## What objdiff computes

**Code** (`objdiff-core/src/diff/code.rs`):

`percent = (1 − min(D, M) / M) × 100`, with `M = 100 × (number of left instructions)`, and `percent = 100` when `M = 0` (lines 145-151).

`D` adds up per row (constants at lines 56-59, logic at lines 425-523):

| Row | Penalty |
|---|---|
| left-only or right-only | 100 |
| mnemonic differs, or same mnemonic and a different count of operand parts | 60 |
| each differing operand part where the left part is a number | 1 |
| each differing operand part otherwise (register, `dword`, `+`/`-`, relocation, branch) | 5 |
| same mnemonic id, different mnemonic text | 5 |
| same text, different length | 5 |
| same text, same length, different bytes | 0 |

Alignment is patience diff on mnemonic ids only (line 177). A table dword counts as one instruction and each byte after it as one more (`arch/x86.rs:131-164`).

Relocation targets depend on a setting. The GUI defaults to `name_address` (`config-schema.json:4-6`). The report forces `none` (`objdiff-cli/src/cmd/report.rs:87`), where any two relocations of the same type are equal (`diff/code.rs:299-312`).

**Data** (`diff/data.rs`): `B = 2E / (L + R)`, where `E` is bytes in equal runs of a patience diff over bytes (lines 83-85; `similar-3.1.1/src/common.rs:130`). With relocations: `ratio = (B × L + Rm) / (L + Rt)`, where `Rt` is relocation bytes over offset pairs and `Rm` those that matched (lines 429-476). BSS symbol: 100 if sizes are the same, otherwise 50 (line 23). Section: size-weighted mean over left symbols (lines 509-529), raised to the whole-section byte ratio if all left relocations match (lines 303-311).

**Report** (`report.rs:276-283,303-326`, `bindings/report.rs:243-251`): fuzzy = `Σ(percent × size) / Σ size` over left functions. Matched code = sizes of functions at exactly 100.0. Data counts per section only, and only at exactly 100.0.

**On fixture F** (M = 900):

| Change | D | objdiff percent |
|---|---|---|
| `add esp,4` to `add esp,8` | 1 | 99.89 |
| `mov eax,…` to `mov ecx,…` | 5 | 99.44 |
| call target wrong | 5 (0 in report mode) | 99.44 (100 in report mode) |
| `pop ebp` to `leave` | 60 | 93.33 |
| `nop` inserted | 100 | 88.89 |

**Where a different weighting changes the answer:**

| Example | objdiff | With the other weighting |
|---|---|---|
| Wrong call in F | 99.44 (reference costs 5) | 93.33 if a reference costs 60 |
| Two swapped instructions, 9-instruction function | 98.67 (same mnemonics, 12) or 77.78 (different mnemonics, 200) | equal cost if a swap had one price |
| 10 instructions against the first 5 of them | 50.00 one way, 0.00 the other | 50.00 both ways with `M = 100 × max(L, R)` |
| Inserting `90` against inserting a 10-byte `C7 05…` | both 88.89 | 10 times apart if weighted by bytes |
| Wrong index byte, S plus a 256-byte index table | 99.9963 (1 of 27100) | 99.69 if the table is one row at cost 5 (5 of 1600) |
| vtable, all 3 entries wrong | 50.00 | 0.00 if a field counts once |

## diffzilla's code score

The maximum penalty for the function comparison is 100 points per original row. An insertion or deletion costs 100. A changed mnemonic or a different operand count costs 60. A changed operand part costs 1 when the original part is an immediate number and 5 otherwise. A different encoding of the same instruction costs 5 (B7). There is no separate penalty for a swap. Each jump-table entry or index byte is a separate row, and a differing pair costs 5 (B12, B13). The separate instruction-only statistics exclude table rows.

### B24. 100 means identical, and only identical, down to the displayed text

**Example.** F unchanged: exactly 100. A 3000-instruction function with one wrong immediate: under objdiff's weights 1/300000, 99.99967, which rounds to "100.00" at two decimals. Expected: the display is below 100 ("99.99" or similar) and the state is `differing`.

**Observable.** Displayed percent reads 100 only on `matched` rows (B29 covers the labelled masked exception).
**Severity.** FALSE-MATCH. **Source.** Reasoned.

### B25. The score is in 0..100 and has no empty-side shortcut

**Example.** Left 2 instructions, right 50, unrelated. Under objdiff's weights the raw penalty exceeds M and clamps to 0. Expected: a value in 0..100. A left symbol with no instructions against a right with 5: objdiff gives 100 (`diff/code.rs:147-148`). Expected: below 100, `differing`.

**Observable.** Every percent in range; no 100 with bytes on only one side.
**Severity.** FALSE-MATCH. **Source.** objdiff as the floor.

### B26. Adding a real difference never raises the score

**Example.** Compare against left `mov eax,[ebp+8]`, `mov ecx,[ebp+0Ch]`, `mov edx,[ebp+10h]`, `ret`.

- R1 = `mov ecx,[ebp+0Ch]`, `mov edx,[ebp+10h]`, `ret`. objdiff: 112/400, 72.0%.
- R2 = `51` (`push ecx`) followed by R1, one more real difference. objdiff's alignment changes and it gives 60/400, 85.0%.

Expected: score(R2) ≤ score(R1). A test can apply differences one at a time to a fixture and assert the sequence never rises. Fixing a difference, the reverse, never lowers it.

**Observable.** Percent across the sequence.
**Severity.** FALSE-DIFFERENCE, misleading the user about progress. **Source.** objdiff trace (`diff/code.rs:175-177`, `similar` patience and Myers).

### B27. One change costs less in a large function

**Example.** One replaced instruction. 10 instructions: 94.00 under objdiff's weights. 100 instructions: 99.40. Expected: the larger function scores higher, whatever the weights.

**Observable.** Compare two generated functions.
**Severity.** FALSE-DIFFERENCE. **Source.** objdiff.

### B28. Swapping sides does not have to give the same score

The maximum penalty uses the left row count. A changed immediate number on the left costs 1 where another changed operand part costs 5. The left side is always the original, so the direction problem never arises in use. The score therefore does not have to be the same both ways. The state and the flagged row must be the same both ways.

**Example.** Build both sides from two objects so swapping is possible. A = 10 instructions, B = the first 5 of them. objdiff: A against B 50.00, B against A 0.00 (`diff/code.rs:145`). `push 5` against `push OFFSET _g`: objdiff charges 1 one way and 5 the other (`diff/code.rs:364-375,481-488`). Expected: the same state both ways (`differing`), the same flagged row, and the two scores may differ.

**Observable.** Run both ways.
**Severity.** FALSE-DIFFERENCE. **Source.** objdiff as the floor.

### B29. Masks change the report, never the raw result

A row whose differences all lie in masks is `masked`. It may report a higher score, even 100, but only with the masked label. The raw state and raw score are still available. Masked bytes never count as `matched`.

**Example.** F with `add esp,8` on the right and a mask on that immediate. Raw: `differing`, 99.89 under objdiff's weights. Reported: `masked`. Remove the mask: the report returns to what it was.

**Observable.** Raw values unchanged; totals show masked bytes on their own line.
**Severity.** FALSE-MATCH.

### B30. Fill is calculated and is not part of the code score

Fill is what follows the last instruction of the code, in a pad pattern (`CC`, `90`, `8D 49 00`, `8D 40 00`, `8D A4 24 00 00 00 00`, `8D 9B 00 00 00 00`, `8B FF`), up to the next alignment boundary or next symbol.

**Example.** `55 8B EC 8B 45 08 83 C0 01 5D C3` at 0x401000, followed by `CC CC CC CC CC` up to 0x401010. Right: the 11 bytes, no fill. Expected: `matched`, 100, note "5 bytes fill". objdiff trims trailing `int3` only for x64 and otherwise only `nop` (`arch/x86.rs:191-196,417-419`), so it scores 500/1100, 54.55%.

Not fill: `CC` before the `ret`; `90` between the `ret` and a jump table; pad bytes past the alignment boundary, which belong to a gap row.

`CC` after the last instruction is left out even when the mapping records the size, with the note "5 bytes of int3 fill after the last instruction are left out of the score". This applies only when that instruction does not run on into the `CC` (`ret`, `jmp`, `hlt`, `ud2`). It never applies to a `CC` that a branch in the function lands on, because that `CC` is executed. Other pad patterns inside a recorded size are still charged (A51).

Trim differing fill from the function comparison. If the rest matches and the extent and placement are confirmed, the row is still `matched`. The linked To do page counts differing fill bytes for the whole image under Fill.

**Implementation limit.** The trailing-fill check trims only the `CC` bytes that this rule allows, within a recorded function size. Whole-image mode can report per-row fill bytes and padding findings. It has no dedicated image-wide fill-differs count.

**Observable.** Percent, note, and the fill byte count in totals.
**Severity.** FALSE-DIFFERENCE. **Source.** x86 fact.

### B31. Every score under 100 has a stated reason

The reason gives the kind of difference, where, and both values. With storage comparison enabled, a reference to the same text in read-only data on the left and writable data on the right is `differing`, with the reason "same text; read-only against writable". The paired string's own row reads `placement-only` when its bytes match and its extent is confirmed.

**Implementation limit.** The comparator flags the operand when its target storage differs. It has no dedicated same-text message for this case. The string row reports "Storage kind differs".

**Example.** Data row at 0% (B33): "rebuilt has 1 extra byte at +0; the other 16 agree when realigned". Code row at 99.44: "call target: `?g@@YAHH@Z` against `?g@@YGHH@Z` at +07".

**Observable.** No row below 100 has an empty reason; the reason's offset is the first flagged row.
**Severity.** MISSED-WARNING.

---

# Part 3. Data comparison

### B32. Data is compared by position

The score is bytes equal at the same offset, over the longer extent. A probable zero tail of fill past the shorter side (B38) is left out of the row's score. Only the raw figure includes it.

**Example.** 16 bytes, one differs: 15/16, 93.75. Left 16 bytes with a non-zero tail, right the first 12: 12/16, 75.00 (objdiff: 2×12/28, 85.71). If the 4 left tail bytes are zero and under alignment, the row scores 100 and raw shows 75.00.

**Observable.** Percent and the differing offset.
**Severity.** FALSE-MATCH if a shifted layout scores high.

### B33. Inserted data may be realigned for display only

Realigning changes what the user sees, never the score or the state. The row says why the score is low.

**Example.** Left `01 02 … 10` (16 bytes). Right `AA 01 02 … 10` (17 bytes). Expected: 0 of 17 positions equal, 0%, `differing`, reason "rebuilt has 1 extra byte at +0; the other 16 agree when realigned". The display may show one inserted byte and 16 aligned bytes, marked as realigned. objdiff: 2×16/33, 96.97% (`diff/data.rs:83-85`).

**Observable.** Turning realignment on or off changes no number.
**Severity.** FALSE-MATCH.

### B34. Relocated fields in data compare by target, and each byte counts once

This covers vtables, pointers and function tables. Left field bytes are never compared raw with the right's placeholder. Order matters.

**Example.** `??_7Foo@@6B@`, left `00 11 40 00 40 11 40 00 80 11 40 00`, references to `?a@Foo@@UAEXXZ`, `?b@Foo@@UAEXXZ`, `?c@Foo@@UAEXXZ`. Right 12 zero bytes with three DIR32.

- Same targets: `matched`, 100.
- Right b and c swapped: 4 of 12 bytes equal, 33.33, `differing`. objdiff: 66.67 (`diff/data.rs:466-476`).
- All three wrong: 0. objdiff: 50.00.
- `_handlers: dd _on_a, dd _on_b, dd 0` against `dd _on_b, dd _on_a, dd 0`: 4 of 12, 33.33.

**Observable.** Percent and flagged entries by offset.
**Severity.** FALSE-MATCH. **Source.** COFF fact.

### B35. A field's own link proves only that field

It says nothing about the rest of the symbol or about the target's own row, and it is not evidence for pairing. A number that looks like an address is not a reference.

**Example.**

- `_p: dd OFFSET _total` same on both sides, while `_total`'s own row is `differing`. Expected: `_p` is still `matched`, and `_total` is `differing`.
- Left `_p` and `_q` both point at `_total`; right `_r` points at `_total`. Expected: this does not pair `_r` with either.
- Left `00 00 00 00`, no reference. Right `00 00 00 00` with DIR32 on `_x`. Expected: `differing`, NULL against a pointer.
- Left `30 12 45 00`, no reference. Right `30 12 45 00`, no relocation. Expected: `matched` as plain bytes; no reference is invented.

**Observable.** Row states.
**Severity.** FALSE-MATCH.

### B36. Overlapping fields between the sides are a real difference

Never a fault, never an abort. Overlap within one side is an input fault: a warning and `not proved`, with the run continuing.

**Example.** 8 bytes. Left: field +0..+3 (DIR32 `_a`), then `11 22 33 44`. Right: `00 00`, field +2..+5 (DIR32 `_a`), then `33 44`. Expected: +0..+5 unequal, +6 and +7 equal, 2/8, 25.00, `differing`, reason "fields overlap: left +0..+3, right +2..+5". Two left references at +0 and +2: a warning that gives both, and `not proved`.

**Observable.** Row present, percent, reason; other rows unaffected.
**Severity.** REFUSAL if it aborts; FALSE-MATCH if it passes.

### B37. The compared extent is stated

COFF gives no size for most data symbols. On the right, the extent is the COMDAT section length, or else up to the next symbol or section end. On the left, it is the mapped size if stated (hard), or else up to the next mapped symbol (soft). The row states how much was compared.

**Example.** Left `_a` at 0x451000, next mapped 0x451020, no stated size. Right `_a` at `.data+0x10`, next symbol `.data+0x28`. Expected: 24 bytes compared, the row says "compared 24 of 32 left bytes", and the tail follows B38.

**Observable.** Extent text on the row.
**Severity.** MISSED-WARNING. **Source.** COFF fact.

### B38. A tail past the shorter side is decided by its evidence

**Example.** Right is last in a section aligned to 4.

| Right | Left extent | Left tail | Expected |
|---|---|---|---|
| 13 | soft 16 | `00 00 00` | fill, `matched`, 100 |
| 12 | soft 16 | `00 00 00 00` | the probable zero tail is left out of the row: 100, with the raw 75 still shown. The row has the "size unconfirmed" chip while nothing confirms the left size, and reads as settled once the size is confirmed, for example by recording it (line 4). The gap (4) reaches the alignment (4), so a hole finding is also raised |
| 12 | soft 16 | `11 22 33 44` | `not proved`, 75, "nonzero tail: an unmapped symbol or a longer array" |
| 12 | hard 16 | `00 00 00 00` | the zero tail is fill under the alignment and is left out of the row: 100, note "4 zero bytes of padding inside the mapped size are left out of the score" |
| 12 | hard 16 | `11 22 33 44` | `differing`, 75 |
| 20 | soft 16 | none | `differing`: rebuilt runs over the next mapped symbol |

Recording the left size settles the case.

**Observable.** State, percent and reason per line.
**Severity.** FALSE-MATCH for zero tail called equal; FALSE-DIFFERENCE for line 1 flagged. **Source.** COFF fact.

### B39. Uninitialized data has no bytes; compare size and kind

On the left, data is uninitialized when its address lies past the section's raw data, whatever the section is called. Linkers often merge `.bss` into the tail of `.data`. On the right, it lives in a section with `IMAGE_SCN_CNT_UNINITIALIZED_DATA`, or is a common symbol (external, section 0, value = size).

**Example.**

- Left `_buf` 0x100 past raw data, right common `_buf` value 0x100. Expected: `matched`, note "no contents to compare".
- Right 0x80. Expected: `differing`, reason shows both sizes. The score is the smaller size divided by the larger size.
- Right smaller, and the rest of the left extent is under alignment: left `_p` is inferred 8 bytes because its next symbol is 8 up, right `_p` is 4 bytes. Expected: `matched` at 100, read as initialized data reads, with the left size inferred.
- Left `00 00 00 00` in raw `.data`, right `.bss` size 4. Expected: `differing`, "initialized zero against uninitialized".

**Observable.** State; never a byte diff shown for a side with no bytes.
**Severity.** FALSE-MATCH. **Source.** PE and COFF facts.

### B40. Strings and constants as their own rows

Numbered data rows compare by position like all data, and display as text where the bytes are text. A numbered BSS definition can be `address-only`. A mangled static name that ends in `$S` and digits can pair by the text before that suffix. The suffix rule does not apply to a bare `$S12` or to a number in the middle of a name (B15).

**Example.** `"hello\0"` against `"hallo\0"`: 5/6, 83.33, reason shows character 1. `"abc\0"` against `"abcd\0"`: 3 of 5 positions equal (+3 is `00` against `64`, +4 has no left byte), 60.00. A `__real@` row with the same 8 bytes under two spellings: `matched`.

**Observable.** Percent, and text in the row.
**Severity.** FALSE-MATCH.

### B41. A byte no symbol claims belongs to a gap

It does not enter the previous symbol's score, unless B37 and B38 put it in the compared extent.

**Example.** Left `_a` hard 12 bytes, next mapped at +16, the 4 bytes between are `DE AD BE EF`. Right `_a` 12 same bytes. Expected: `_a` `matched`; a separate gap entry of 4 bytes, nonzero, is listed and not counted as fill.

**Observable.** `_a` row and a gap entry in the module.
**Severity.** MISSED-WARNING. **Source.** Reasoned.

### B42. Initialized data with internal pointers

A section offset may locate a target inside its own object. It is never compared across sides.

**Example.** Left `_tbl` at 0x451000: `08 10 45 00 00 00 00 00 05 00 00 00`, reference at +0 to `_tbl`, so `_tbl+8`. Right `_tbl` at `.data+0x40`.

- `08 00 00 00`, DIR32 on `_tbl`. Expected: same.
- `48 00 00 00`, DIR32 on section symbol `.data`, which lands on `_tbl+8`. Expected: same.
- `_tbl` moved to `.data+0x80`, field `88 00 00 00`. Expected: same.
- `04 00 00 00`, DIR32 on `_tbl`, so `_tbl+4`. Expected: `differing`, "+8 against +4".

**Observable.** State; no change when the symbol moves in its section.
**Severity.** FALSE-DIFFERENCE, FALSE-MATCH on the last line. **Source.** COFF fact.

---

# Part 4. Pairing

Switch tables are part of their function and compare under B12 and B13. A table stored in a separate numbered symbol is read through under B15, with entries that land in the function still compared by row.

### B43. Allowed evidence

A left symbol pairs with a right symbol when the module agrees, the decorated name matches, and the kind agrees (code with code, data with data). A pairing that the user recorded also counts, and is labelled as recorded. A recorded pair of code with data is refused, with a warning. Numbered symbols use B45.

**Example.** Left `?f@@YAHH@Z`, module `a`. `a.obj` defines `?f@@YAHH@Z`. Expected: paired. A recorded pair of `?f@@YAHH@Z` with data symbol `_table`: refused, and both are left unpaired.

**Observable.** Which right symbol the row lists; a label on recorded pairs.
**Severity.** FALSE-MATCH. **Source.** objdiff (`diff/mod.rs:655-718`).

### B44. Forbidden evidence

None of these may decide a pair or a target's identity. A suggestion may be shown, as a suggestion, and has no effect on states or totals.

**Example.**

| Evidence | Case | Expected |
|---|---|---|
| Demangled name | `?f@@YAXH@Z` against `?f@@YGXH@Z`, both `f(int)` | both unpaired |
| Demangled name | `?g@X@@QAEHXZ` against `?g@X@@QBEHXZ`, both `X::g` | both unpaired |
| Raw section offset | `_a` and `_b` both at `.data+0x10` | no pair |
| Identical bytes | named `?a@@YAXXZ` and `?b@@YAXXZ`, both `C3` | no pair |
| File order | third function on each side, different names | no pair |
| First found | two candidates | `ambiguous` |
| A field's link | B35 | no pair |

**Observable.** States; turning a demangler off changes no pair.
**Severity.** FALSE-MATCH.

### B45. Numbered symbols pair through what they are and where they are used

First by use site: both referenced from the same aligned row of a paired symbol. Then by content (B15). Candidates with fully identical content may be assigned in address order, because any assignment gives the same result, but the choice must be stable. Linked mode pairs numbered data the same way, through paired references. Numbered `_$E` code pairs by its slot's place, then by use site; the name is the fallback, and is refused when links place that rebuilt symbol elsewhere.

**Example.** Left 0x4510A0 contains 1.0, and 0x4510A8 contains 2.0. Right `$T5` contains 2.0, and `$T6` contains 1.0. Expected: 0x4510A0 with `$T6`, 0x4510A8 with `$T5`, both `matched`. For near matches, pair by aligned use site without a percentage threshold. Report conflicting links as conflicts. objdiff takes the first 100% candidate, then the best at 50% or more, and only for `@n`, `_$E`, `$LC` names (`diff/mod.rs:854-894`, `obj/read.rs:115-127`).

**Observable.** Paired names; states.
**Severity.** FALSE-DIFFERENCE, or FALSE-MATCH if mis-paired.

### B46. Pairing is one-to-one and unpaired symbols are visible

A left symbol with no counterpart is `left-only`, shown one-sided, with no percent. A right symbol with no counterpart is `right-only` and is never dropped. Things that are not symbols of interest are not rows.

**Example.**

- `a.obj` has an extra `?extra@@YAXXZ`, 200 bytes. Expected: 1 `right-only` row, and the module is not described as fully matched. objdiff's rollups use left symbols only (`diff/data.rs:509-529`, `report.rs:252-253`).
- `$L47` labels inside a function, `.bf`, `.ef`, `.lf`, `.file`, `@comp.id`, section symbols. Expected: no `right-only` row for any of them.

**Observable.** Row list.
**Severity.** MISSED-WARNING; FALSE-DIFFERENCE for noise rows. **Source.** COFF fact.

### B47. Ambiguity means no guess, and same-named statics pair only within their modules

**Example.** Left `?helper@@YAXXZ` at 0x401200 (module `a`) and 0x402200 (module `b`). `a.obj` and `b.obj` each define it with storage class 3.

- Expected: each pairs inside its module. If only `b`'s body differs, only the 0x402200 row is `differing`.
- The same left symbol with no module recorded: `ambiguous`, reason lists both objects, no comparison counted.
- `_x` strongly defined in both `a.obj` and `b.obj`, mapping says `a`: paired with `a`; `b`'s copy is `right-only` with a duplicate warning.

objdiff takes the first unmatched candidate (`diff/mod.rs:898-904`).

**Observable.** States; the candidate list on the row.
**Severity.** WRONG-LOCATION; FALSE-MATCH on a wrong pick. **Source.** COFF fact; reasoned.

### B48. COMDAT

A COMDAT copy lives at offset 0 of its own section, so offsets are worthless as identity. Which copy survives a link cannot be proved from an object alone.

**Example.** `?get@Foo@@QBEHXZ`, selection ANY, in `a.obj` and `b.obj`; the mapping says module `a`.

- Expected: compare with `a`'s copy. `b`'s copy is not a `right-only` row; it is a discarded duplicate.
- The copies differ in bytes. Expected: a warning, "copies differ; link order decides".
- Only `b.obj` has one. Expected: compare with it, note and warning "copy from b.obj; mapping says a".
- An associative section (selection 5, `.xdata$x` tied to a `.text` COMDAT) follows its parent.

**Observable.** Which object the row lists; warnings.
**Severity.** MISSED-WARNING; FALSE-DIFFERENCE for duplicate rows. **Source.** COFF fact.

### B49. A weak external and its default are one reference

Storage class 105, with an auxiliary record that gives the default.

**Example.** Right `E8 <REL32 _alias>`, where `_alias` is class 105 with default `_real`.

- Left target `_real`: same, note "through weak alias".
- Left target `_alias`: same.
- Left target `_other`: `differing`.
- `_alias` itself is no separate row and counts as one field.

The object alone cannot prove whether a strong `_alias` replaced the default at link time. The left target settles that. objdiff records only a flag (`obj/read.rs:163-165`) and compares names (`diff/code.rs:349`).

**Observable.** State, one row.
**Severity.** FALSE-DIFFERENCE; FALSE-MATCH on line 3. **Source.** COFF fact.

### B50. Static initializers are verified, not assumed

`_$E` functions, their wrappers and the `.CRT$XCU` table compare through every numbered link. Order in the table is real. The pairing in the first example is by content. `_$E` code pairs by its slot's place, then by use site; the name is the fallback, and is refused when links place that rebuilt symbol elsewhere (B45).

**Example.**
```
left:  _$E1: B9 <DIR32 _a> E8 <REL32 ??0Foo@@QAE@XZ> C3
       _$E2: B9 <DIR32 _b> E8 <REL32 ??0Foo@@QAE@XZ> C3
right: _$E8: B9 <DIR32 _b> E8 <REL32 ??0Foo@@QAE@XZ> C3
       _$E9: B9 <DIR32 _a> E8 <REL32 ??0Foo@@QAE@XZ> C3
```
- Expected: `_$E1` with `_$E9`, `_$E2` with `_$E8`, both `matched`.
- Right `_$E8` calls `??0Bar@@QAE@XZ`. Expected: the row paired with `_$E2` is `differing`, and so is any field reading it.
- Wrappers `_$E3: E8 <_$E1> E8 <_$E2> C3` against the right calling them in the opposite order. Expected: `differing`, both calls flagged.
- `.CRT$XCU`: `dd init_a, dd init_b` against `dd init_b, dd init_a`. Expected: `differing`, 0%.

objdiff calls any two `_$E` links equal without reading them (`diff/code.rs:325-329`, `diff/data.rs:58-62`).

**Observable.** Pairs, states.
**Severity.** FALSE-MATCH.

### B51. Exception tables and unwind funclets compare in full

Each is a row of its own, in the rollups, whichever way it is spelled. The chain is function, handler, funcinfo, unwind table, funclet. `.text$x` and `.xdata$x` are grouped by the linker, so a funclet may be far from its parent; location is not evidence.

**Example.**
```
?f@@YAXXZ prologue:  6A FF  68 <DIR32 __ehhandler$?f@@YAXXZ>  64 A1 00 00 00 00  50  64 89 25 00 00 00 00
__ehhandler$…:       B8 <DIR32 __ehfuncinfo$?f@@YAXXZ>  E9 <REL32 ___CxxFrameHandler>
__ehfuncinfo$…:      20 05 93 19  02 00 00 00  <DIR32 __unwindtable$?f@@YAXXZ>  00 00 00 00 (×4)
__unwindtable$…:     FF FF FF FF  <DIR32 funclet$0>  00 00 00 00  <DIR32 funclet$1>
funclet$0:           8D 4D F0  E9 <REL32 ??1Foo@@QAE@XZ>
funclet$1:           8D 4D E0  E9 <REL32 ??1Bar@@QAE@XZ>
```
- Right swaps the two funclet pointers. Expected: the unwind table is `differing` at +4 and +12.
- Right funcinfo begins `21 05 93 19`. Expected: `differing` at +0.
- Funclet 1 destroys `??1Foo@@QAE@XZ` instead. Expected: that funclet is `differing`, and it counts in the module total.
- The zero after `64 A1` is plain bytes, not a field.
- Spelled `$L19285`/`$T19288` on one side and named on the other: the same results, paired by walking the chain.

objdiff hides `__unwind*`, `__catch*` and `except_data_*` from its rollups (`obj/read.rs:172-179`, `report.rs:288-294`, `diff/data.rs:585-590`). Score the parent on its own bytes. A differing funclet has its own row and appears as a note on the parent.

**Observable.** Rows for each part; module bytes include them.
**Severity.** FALSE-MATCH. **Source.** x86 and MSVC layout fact.

### B52. Thunks and imports

**Example.**

- Compiler adjustor `?f@Foo@@W3AEXXZ`: `83 E9 04 E9 <REL32 ?f@Foo@@UAEXXZ>`. An ordinary function row. `83 E9 08` on the right: `differing`.
- `FF 15 <DIR32 __imp__Sleep@4>` against `E8 <REL32 _Sleep@4>`: `differing`, a real difference (6 bytes against 5; missing `dllimport`).
- Import library thunk `_Sleep@4: FF 25 <DIR32 __imp__Sleep@4>` on the left, and no rebuilt object contains it: `not compared`, reason "supplied by the linker". Not `left-only`, not counted as matching.
- Incremental link: left `E8` reaches 0x401005, which is `E9` to `?g@@YAHH@Z`, and 0x401005 is marked linker-made. Right `E8 <REL32 ?g@@YAHH@Z>`. Expected: same, note "through linker thunk at 0x401005". One hop only.

**Observable.** State, reason.
**Severity.** FALSE-DIFFERENCE; FALSE-MATCH on line 2. **Source.** x86 fact; reasoned.

### B53. What one object can and cannot prove

Reports must not claim what is on the right-hand side of this table.

| Provable from the object alone | Not provable from the object alone |
|---|---|
| Section bytes, characteristics, alignment | Final address of anything |
| Relocation offset, type, symbol, addend | Which COMDAT copy the linker selected |
| Storage class (static, external, weak) | Whether a weak default was overridden |
| COMDAT selection and associative parent | Identical-code folding |
| Weak default name | Order of contributions from other objects |
| Common symbol size | Size of an ordinary data symbol (only the distance to the next one) |
| The bytes of a defined numbered target | Which source construct a number came from |
| | The contents of an undefined target (only its name) |
| | Whether padding belongs to the previous symbol |

**Example.** Right `_g` undefined, left `_g` at 0x451230, right refers to it. Expected: the field is the same by name; the row does not claim anything about `_g`'s contents. `_g`'s own row, in its own module, does that.

**Observable.** Reason text never asserts the right column.
**Severity.** FALSE-MATCH. **Source.** COFF fact.

---

# Part 5. States and rollups

### B54. The states and what each promises

| State | Promise | Percent | Counts as matching |
|---|---|---|---|
| `matched` | Every byte and field in the compared extent is proved the same | 100 | yes |
| `masked` | Raw differs; every difference lies in a mask | raw shown; reported may be higher | no |
| `differing` | At least one real difference | below 100 | no |
| `not proved` | No real difference found, but something could not be confirmed | below 100 in the strict score; a field that is unresolved or only observed costs 5 in the strict score and nothing in the code-only score (`code_only_percent`, see [comparison scores](../reference/comparison-scores.md)) | no |
| `left-only` | Object was read; no counterpart for this mapped symbol | none | no |
| `right-only` | Rebuilt symbol with no mapped counterpart | none | no bytes |
| `ambiguous` | Several candidates, none picked | none | no |
| `not compared` | Not reached; the reason says why | none | no |
| `failed` | Comparison was tried; input is malformed | none | no |

`fill` is a byte bucket and not a row state.

"Size unconfirmed" is not a state. It is a chip on a row whose score is still 100. A zero tail past the shorter side is left out of the row (B38), so the row reads 100 and the raw figure is still available.

**Example.** F (`matched`); F with `add esp,8` (`differing`); same with a mask (`masked`); F with B2's disagreement (`not proved`); `b.obj` missing (`not compared`); `?helper` with no module (`ambiguous`).

**Observable.** Each state appears as a distinct label.
**Severity.** FALSE-MATCH.

### B55. Only `matched` counts as matching

Things not compared are labelled and count separately from matches.

**Example.** One 100-byte row in each of the 8 mapped states. Matched bytes: 100 of 800 (`right-only` adds none), and the `masked` row appears on its own line. A flag saying a unit is complete never turns `not compared` into matching; objdiff does that (`report.rs:260-264,303-307`).

**Observable.** Matched byte total.
**Severity.** FALSE-MATCH.

### B56. Conservation

Rows in equal rows out. Every mapped byte is in exactly one bucket. A byte under two rows, such as aliases at one address, counts once, in the worse state.

**Example.**

| Bucket | Rows | Bytes |
|---|---|---|
| `matched` | 4 | 1000 |
| `differing` | 2 | 600 |
| `not proved` | 1 | 100 |
| `left-only` | 1 | 200 |
| `ambiguous` | 1 | 50 |
| `not compared` | 1 | 50 |
| fill | | 20 |
| Total mapped | 10 | 2020 |

`_a` and `_b` at one address, 16 bytes: 2 rows, 16 bytes. objdiff drops units with no target (`report.rs:202-212`), so its totals shrink.

**Observable.** Sum the report's buckets and compare with the mapping's row count and bytes.
**Severity.** FALSE-MATCH when a bucket leaks into matched; MISSED-WARNING otherwise.

### B57. Rollups are exact sums and do not depend on grouping

Two numbers: matched bytes percent, and byte-weighted mean score. In the strict totals, rows with no percent count as 0 in both. In the measured progress beside them, rows with no percent are counted apart and never as zero. Fill is outside both. Rebuilt-only definitions have a separate count outside the mapped denominator. An extra definition still prevents a fully matched module.

**Example.** Using B56 with `differing` at 75 and `not proved` at 99, strict: matched 1000/2000, 50.0%. Mean (100000 + 45000 + 9900)/2000, 77.45%. Measured, with the 300 bytes of `left-only`, `ambiguous` and `not compared` counted apart: matched 1000/1700, 58.82%; mean 154900/1700, 91.12%. Move a symbol to another module: image totals do not change. Sum of modules equals image. 100 shows only if all 2000 bytes are `matched`.

**Observable.** Recompute from rows.
**Severity.** FALSE-MATCH. **Source.** objdiff (`report.rs:303-312`) as the shape; reasoned.

### B58. A missing object means not compared

`left-only` needs an object that was read. If it was not read, nothing is known.

**Example.** `b.obj` is absent or failed to compile; its module has 12 rows, 3000 bytes. Expected: 12 `not compared`, reason "no rebuilt object". Totals still include 3000 mapped bytes, 0 matched. An object present on the next run moves those rows to real states.

**Observable.** State, reason, totals.
**Severity.** FALSE-DIFFERENCE if shown as `left-only`; FALSE-MATCH if counted.

### B59. One bad symbol does not stop the others

**Example.** A right function with a relocation of an unknown type at its start, or a field running past the end of its section. Expected: that row is `failed`, with a reason that gives the offset and type; every other row in the object and image still has its state; the run finishes. objdiff fails the whole object (`arch/x86.rs:126-128,306`, `diff/mod.rs:225-231`).

**Observable.** One `failed` row, all others present.
**Severity.** REFUSAL. **Source.** objdiff as the floor.

### B60. The same inputs give the same report

The report does not depend on thread count, run order or machine speed. No time-limited fallback may change a result. Ties sort by address.

**Example.** Run with 1 thread and with 16; run with module order reversed. Expected: byte-identical reports apart from timestamps. Totals use exact arithmetic, so summation order cannot change them; objdiff adds `f32` values (`report.rs:308`).

**Observable.** Compare report files.
**Severity.** FALSE-DIFFERENCE.

### B61. A filter or row limit does not change totals

**Example.** Module of 612 rows, filter `differing`, show first 100. Expected: totals still 2020 bytes and 612 rows, a line "showing 100 of 612", and the same image figures. Sorting also changes nothing.

**Observable.** Totals before and after the filter.
**Severity.** FALSE-MATCH if hidden rows drop out of the denominator.

### B62. Warnings are never buried

A warning that needs action shows on its row, and is counted at module and image level. A filter does not hide the count. A mask cannot silence it.

**Example.** B2's disagreement at 0x401008. Expected: warning on the row, "1 warning" on the module and image; still counted with the filter set to `matched`; still counted with a mask over that field.

**Observable.** Warning counts at each level.
**Severity.** MISSED-WARNING.

### B63. Symbol order is reported and does not touch scores

Rebuilt order can break the final image even when every function is right.

**Implementation limit.** The order note does not exist in image mode.

**Example.** Left `f`, `g`, `h` by address. Right `g`, `f`, `h` by section offset. Expected: the scores and states of all three do not change; module note "function order differs: `f`, `g`"; the module is not described as fully matched. objdiff has this in its view (`diff/mod.rs:459-523`).

**Observable.** Module note; unchanged row scores.
**Severity.** MISSED-WARNING. **Source.** objdiff; reasoned.

---

# Part 6. Metamorphic rules

These need no expected value. To allow swapping and self-comparison, a harness can build the left side from an object: symbols and references taken from its own relocations.

### B64. Consistent renaming changes nothing but the displayed names

**Example.** Rename `_total` to `_sum` in the mapping and the object: same states and percents. Renumber `$T999` to `$T5` on the right only: same states and percents. Negative control: rename `_total` to `_sum` on the right only: F becomes `differing`.

**Observable.** Compare reports with names masked out.
**Severity.** FALSE-DIFFERENCE.

### B65. Swapping sides mirrors the result

**Example.** A = F; B = F with `51` inserted at 0C. A against B: 1 right-only row. B against A: 1 left-only row at the same place, same state (`differing`). The percent may differ: A against B is 88.89 on 9 left instructions, B against A is 90.00 on 10, under objdiff's weights.

**Observable.** Row-by-row mirror.
**Severity.** FALSE-DIFFERENCE.

### B66. Reordering unrelated functions does not change their own scores

**Example.** Move `?h@@YAXXZ` ahead of `?f@@YAHH@Z` in the right `.text`, with the relocations still correct. F's row, rows and percent do not change. Only the order note of B63 may.

**Observable.** Compare F's row before and after.
**Severity.** FALSE-DIFFERENCE.

### B67. A byte outside a symbol does not change that symbol

The only way a change reaches another row is a numbered link that reads it.

**Example.**

- Flip a byte in `?g@@YAHH@Z`'s body: `?g`'s row changes; F's does not, because a named link is compared by name.
- Flip a byte in `$T999`: `$T999`'s row and every row reading it change; nothing else.
- Flip a byte in a gap: the gap entry changes; no symbol row does.

**Observable.** Diff of two reports lists exactly those rows.
**Severity.** WRONG-LOCATION.

### B68. Adding a mask never changes raw identity

**Example.** Add a mask anywhere. Raw state and raw score of every row do not change. On a `matched` row nothing changes at all. Remove the mask: the report is byte-identical to before.

**Observable.** Compare raw columns; compare whole reports after removal.
**Severity.** FALSE-MATCH.

### B69. Inserting a NOP changes one row, plus shifts

**Example.** F with `90` inserted on the right at 0C. In F's diff: exactly one right-only row; every other row unflagged; right offsets after it +1. In the report: F `differing`; every other symbol row unchanged. Remove the NOP: back to `matched`. On S, insert in case 0: no table entry flagged. In this test, do not insert the NOP between a `rel8` branch and its target when the branch is at the limit of its range. The extra byte would push the target out of `rel8` range, the branch would need a `rel32` encoding, and a second row would change.

**Observable.** Row counts; diff of two reports.
**Severity.** WRONG-LOCATION.

### B70. Renumbering, moving and self-comparison change nothing

**Example.**

- Add 1000 to every number on the right. No change.
- Shuffle numbered constants in `.rdata` on the right. No change other than a possible order note.
- Insert 16 unrelated bytes at the start of right `.data`, with a symbol for them, so every offset moves. No change beyond 1 new `right-only` row.
- Compare any object with a left side built from itself. Every row `matched`, 100, no warnings.

**Observable.** Compare reports.
**Severity.** FALSE-DIFFERENCE; self-comparison failing exposes either kind.

---

# Where this should beat objdiff

All paths are in objdiff v3.8.3, under `objdiff-core/src/` unless stated. Some of these depend on objdiff's settings; the setting is named.

| # | Case | What objdiff does | Location | Rule |
|---|---|---|---|---|
| 1 | `33 C0` against `31 C0`, or any same-length encodings, or undecodable bytes of equal length | Scores 0 penalty, reports 100 | `diff/code.rs:451-527` | B7 |
| 2 | `C7 05 <_g> <_h>` against `C7 05 <_g> <_other>`, or `C7 05 <_g> 00 00 00 00` | Uses one relocation per instruction; second field ignored and displayed as a number | `obj/mod.rs:117-132`, `diff/code.rs:451-452`, `arch/x86.rs:231-267` | B9 |
| 3 | Calls to two different COMDAT functions, or pushes of two different COMDAT strings | With default settings (`name_address`, sections not combined), same section name, offset 0 and addend means equal, with no name check | `diff/mod.rs:965-979`, `diff/code.rs:330` | B14, B18, B44 |
| 4 | Two `$SG` strings at the same `.data` offset with different text | Equal by address; data-value check is a no-op on x86, and in `data_value` mode names are ignored entirely | `arch/mod.rs:465-472`, `diff/display.rs:889-908`, `diff/code.rs:322-345` | B15, B18 |
| 5 | Any two `_$E` links | Equal without reading them, in code and in data | `obj/read.rs:115-127`, `diff/code.rs:325-329`, `diff/data.rs:58-62` | B50 |
| 6 | `.CRT$XCU` entries swapped | Both compiler-generated, so reported as matching | `diff/data.rs:58-62` | B50 |
| 7 | `$L`, `$T`, `$S`, `$SG`, `??_C@`, `__real@` with different numbers or spellings | Not normalized or compiler-generated; exact name or raw offset only | `obj/read.rs:66-127` | B15, B16 |
| 8 | Progress report with a wrong call target | Report mode `none` costs 0 for any relocation target, and a left number against a right relocation is equal | `objdiff-cli/src/cmd/report.rs:87`, `diff/code.rs:299-312,369,384` | B8, B14 |
| 9 | Differing unwind funclet or unwind table | Hidden from rollups | `obj/read.rs:172-179`, `objdiff-cli/src/cmd/report.rs:288-294`, `diff/data.rs:585-590` | B51 |
| 10 | Data with a byte inserted at the start | 96.97, position-insensitive, no reason given | `diff/data.rs:83-85` | B32, B33 |
| 11 | vtable with every entry wrong | 50.00, because each byte counts twice | `diff/data.rs:466-476` | B34 |
| 12 | BSS 1 byte or 4095 bytes short of 4096 | Flat 50; section score takes the higher of two methods | `diff/data.rs:23,560-573` | B39 |
| 13 | Data section score | Raised to whichever method is higher | `diff/data.rs:303-311` | B32 |
| 14 | No rebuilt object, unit flagged complete | Counted as 100 | `objdiff-cli/src/cmd/report.rs:260-264,303-307` | B55, B58 |
| 15 | No target object | Unit dropped from totals | `objdiff-cli/src/cmd/report.rs:202-212` | B56 |
| 16 | Extra rebuilt function; empty section | Not counted; empty section is 100 | `diff/data.rs:509-529`, `objdiff-cli/src/cmd/report.rs:252-253` | B46 |
| 17 | Two same-named candidates | First unmatched wins, without a word | `diff/mod.rs:898-904` | B47 |
| 18 | Numbered symbols that differ slightly | Pairs by similarity at 50% or more | `diff/mod.rs:872-875` | B45 |
| 19 | Score direction | 50.00 one way, 0.00 the other; penalty depends on which side has the number | `diff/code.rs:145,364-375,481-488` | B28 |
| 20 | Adding a real instruction raises the score | 72.0 to 85.0 through alignment on mnemonics only | `diff/code.rs:175-177` | B26 |
| 21 | Empty left side | 100 | `diff/code.rs:147-148` | B25 |
| 22 | Unsupported relocation type | Whole object fails | `arch/x86.rs:126-128,306`, `diff/mod.rs:225-231` | B59 |
| 23 | Weak alias against its default | Compared by name; auxiliary record not read | `obj/read.rs:163-165`, `diff/code.rs:349` | B49 |
| 24 | Trailing `CC` or `8D 49 00` on 32-bit | Counted as code: 54.55 on an 11-byte function with 5 fill bytes | `arch/x86.rs:191-196,417-419` | B30 |
| 25 | Table not starting on an instruction boundary; code after the last table entry | Table is decoded as code; or everything up to the next relocation becomes `.byte` | `arch/x86.rs:124-172` | B12 |
| 26 | One wrong index byte | Each byte weighs as an instruction: 99.9963 | `arch/x86.rs:157-164` | B12, B13 |

**Behaviour to retain from objdiff.** Per-operand flags (`diff/code.rs:461-515`), branch comparison by row (`diff/code.rs:376-381`), reading relocations into same-function targets as branches (`arch/mod.rs:309-345`), jump and index table rows (`arch/x86.rs:124-172`), a pairing that the user records, with a kind check (`diff/mod.rs:655-718`), and the symbol order check (`diff/mod.rs:459-523`). The tool must do no worse on any of these.
