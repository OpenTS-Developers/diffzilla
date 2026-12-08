# Model D: replicated definitions

Rules for comparing multiple original copies of a definition with a single rebuilt definition. The mapping records the copies in their original modules. A reviewed Single policy identifies the home module for comparison.

For example, a header can give each module its own constant, startup initializer and `.CRT$XCU` slot. An initializer can read a copy of `ONE_RAD`, multiply by 45.0 and write to its module's `RAD_45`.

For general comparison rules, see [Model B](comparison.md). For save, undo and agent drafts, see [Model C](project-safety.md).

## How to read this

**Placeholders.** Names are shown undecorated: `RAD_45` stands for whatever decorated name the binary or object uses. Command and state names are illustrative. "Adopt" means whatever the tool calls approving a group's policy. Module names `unit_a`, `unit_b`, `unit_c` and `shared` are made up.

**Terms.**

| Term | Meaning |
|---|---|
| Copy | One module's own storage for a header constant, in the original. |
| Initializer | The function that gives a copy its value at startup, in the `_$E` form. |
| Slot | One entry of the `.CRT$XCU` list. It points at an initializer and lives in the same module. |
| Group | All copies of one constant, each with its initializer and slot. |
| Member | One copy in a group, with its initializer and slot. |
| Destination | A field in an initializer that points into the member's own copy. |
| Value operand | Any other operand of an initializer: immediates, constants it reads, functions it calls. |
| Single policy | The rule that the rebuilt program defines the constant once, in the home module. |
| Home | The member the rebuilt definition stands for. Its module is the home module. |
| Omitted | A member other than the home, under an adopted Single policy. Its copy, initializer and slot have no rebuilt counterpart by design. |
| Candidate | A group someone proposed, not yet reviewed. |
| Adopted | A group whose policy a person reviewed and approved. |
| Stale | An adopted policy whose inputs changed since review. |
| Byte categories | The buckets a report sorts every mapped byte into (Model B B56). |
| Surface | A place a verdict appears: the unit report, the image report, the linked report, the package and export. |

**States.** Row states are Model B's: `matched`, `masked`, `differing`, `not proved`, `left-only`, `right-only`, `ambiguous`, `not compared`, `failed`. An omitted member's rows have their own `omitted` state.

**Severity.**

| Label | Meaning |
|---|---|
| FALSE-MATCH | Something is shown as equal or covered when it is not. The worst comparison outcome. |
| UNREVIEWED | A policy changed a verdict without a person's review. |
| SILENT-CORRUPTION | The mapping, a count or a total is wrong and nothing says so. |
| MISSED-WARNING | The tool knew something the reviewer needed and did not show it. |
| FALSE-DIFFERENCE | Something is shown as missing or different when it is equal by design. |
| REFUSAL | The tool blocked the normal case, or a size, that it should have handled. |

**When rules collide,** the order is: no false match, no unreviewed effect, no wrong total, then no false difference.

## Fixture

**REP.** `SAMPLE.EXE`, image base 0x400000, `.text` at 0x401000, `.rdata` at 0x440000, `.data` at 0x450000. Four modules include the header.

| Module | `RAD_45` copy (8 bytes) | `ONE_RAD` copy (8 bytes) | `RAD_45` initializer | Slot |
|---|---|---|---|---|
| `unit_a` | 0x450810 | 0x440110 | `_$E11` at 0x401500 | 0x450104 |
| `unit_b` | 0x450A10 | 0x440310 | `_$E21` at 0x402500 | 0x450108 |
| `unit_c` | 0x450C10 | 0x440510 | `_$E31` at 0x403500 | 0x450110 |
| `shared` (home) | 0x450E10 | 0x440710 | `_$E41` at 0x404500 | 0x450114 |

Each `RAD_45` copy has an eight-byte extent and starts at zero. The fixture uses file-backed zero bytes. The policy tests also use BSS copies. Every `ONE_RAD` copy is `39 9D 52 A2 46 DF 91 3F` (pi/180) and has no initializer. `__real@4046800000000000` (45.0, `00 00 00 00 00 80 46 40`) is one shared constant at 0x440020.

`unit_a`'s initializer, 19 bytes:

```
off  bytes               disassembly
00   DD 05 10 01 44 00   fld   qword ptr [0x440110]   unit_a's ONE_RAD, field at +02
06   DC 0D 20 00 44 00   fmul  qword ptr [0x440020]   45.0, field at +08
0C   DD 1D 10 08 45 00   fstp  qword ptr [0x450810]   unit_a's RAD_45, field at +0E (destination)
12   C3                  ret
```

The other three differ only in the fields at +02 and +0E, which point at their own module's copies.

The slot list runs from 0x450104 to 0x450117: `_$E11`, `_$E21`, `_$E22`, `_$E31`, `_$E41`. `_$E22` (0x45010C) is `unit_b`'s own initializer for its `g_Table`, which belongs to no group.

`unit_a`'s `?Turn@@YAXN@Z` at 0x401200 contains `DC 0D 10 08 45 00`, a reference at 0x401202 to `unit_a`'s `RAD_45` copy. `unit_b` also has a 16-byte `RECT_NONE` copy at 0x450A20. Its `?Clip@@YAXXZ` at 0x402200 contains `A1 28 0A 45 00`, a reference at 0x402201 to that copy with addend +8.

**Rebuilt.** `shared.obj` defines `RAD_45` (8 bytes, uninitialized), `ONE_RAD` (the same 8 bytes) and `_$E1`, which is `DD 05 <DIR32 ONE_RAD> DC 0D <DIR32 __real@4046800000000000> DD 1D <DIR32 RAD_45> C3`. Its `.CRT$XCU` contains `dd <DIR32 _$E1>`. `unit_a.obj` has `DC 0D <DIR32 RAD_45>` with `RAD_45` external, and no copy, initializer or slot of its own. `unit_b.obj` has `A1 08 00 00 00` with DIR32 on external `RECT_NONE`, and one slot, for its `g_Table` initializer.

**Groups in the examples.** `RAD_45` is the four `RAD_45` copies; `ONE_RAD` is the four `ONE_RAD` copies. Each `RAD_45` initializer reads its own module's `ONE_RAD`, so the two groups depend on each other (D4, D5). Unless stated, "adopt `RAD_45`" means that both groups have been reviewed and adopted with `shared` as their home. The tool adopts one group at a time, starting with `ONE_RAD` because `RAD_45` reads it. Counts are for `RAD_45` unless stated.

---

# 1. Groups and evidence

### D1. Copies with initializers are the normal case

**Rule.** A group whose members have initializers and slots can be listed, previewed, adopted and compared. It is never refused because it has initializers. A data-only group (no initializers) is the special case, not the only supported one.

**Worked example.** REP, with `RAD_45` and `ONE_RAD` proposed, home `shared`. List the groups: `RAD_45` appears with 4 members, 4 initializers and 4 slots. Preview: it succeeds and lists the rows that would move. Adopt with review: it succeeds. Nothing says "initializers not supported" or "only data-only groups can be adopted".

**Observable.** Exit codes of list, preview and adopt. Row states afterwards (D15).

**Severity:** REFUSAL.

### D2. Equal bytes on disk prove nothing

**Rule.** These copies start at zero. Any file bytes backing them are zero. Copies with equal bytes can have different values at run time. Equal bytes, equal size or a shared name are never enough to put a zero copy in a group. A zero copy with no initializer has no evidence at all.

**Worked example.** In `unit_c`, the 8 zero bytes at 0x450C18 belong to another constant. Its initializer multiplies by 90.0 instead of 45.0. A proposal adds 0x450C18 to the `RAD_45` group because its bytes and size equal the home's. Expected: refused, under D6, with the reason taken from the initializers (D3), not from the bytes. Separately, propose a zero copy that no slot's initializer writes. Expected: refused with "zero on disk and no initializer: no evidence".

**Observable.** Adoption exit code and reason text. No row changes state.

**Severity:** FALSE-MATCH.

### D3. Equal initializers are the evidence, and only the destination may differ

**Rule.** A member belongs to a group only if its initializer equals the home's initializer, both in the original. Equal means: same length; every byte outside fields the same; fields at the same offsets, with the same width and kind; every value operand the same (D4); every destination pointing into the member's own copy at the same addend as the home's destination into the home copy. The destination is the only thing allowed to differ.

**Worked example.** REP. `_$E11` and `_$E41` differ only at +02 (each module's own `ONE_RAD`) and +0E (each module's own `RAD_45`). Both are allowed: +0E is a destination, and +02 is a value operand that D4 accepts. Expected: `unit_a` is a valid member. Now give `_$E31` an extra `90` before the `ret`, 20 bytes long. Expected: `unit_c` fails, "initializer length 20 against 19". Now make `_$E31`'s destination `DD 1D 18 0C 45 00`, its own copy plus 8. Expected: fails, "destination +8 against +0".

**Observable.** The evidence list per member in the preview, with the offset and both values for each failure.

**Severity:** FALSE-MATCH.

### D4. Value operands compare by what they are

**Rule.** Each value operand in a member's initializer is compared with the operand at the same offset in the home's initializer.

| Member operand | Home operand | Same when |
|---|---|---|
| Immediate | Immediate | The bytes are equal. |
| Numbered constant, such as `__real@…` | Numbered constant | The contents are equal, read through as in Model B B15. The spelling plays no part. |
| Named symbol outside any group | Named symbol | It is the same symbol. |
| A copy in another group | A copy in that group | Same group, same addend, and that group is valid too (D20). |
| Anything else | | Never. |

A value operand that points at a different address with equal bytes is not the same, unless that address is in the same group.

**Worked example.** REP. (a) `_$E31` reads 0x440518, a numbered constant that contains `00 00 00 00 00 80 46 40`, instead of 0x440020. Expected: same. (b) `_$E31` reads `__real@4056800000000000` (90.0). Expected: fails at +08, "45.0 against 90.0". (c) `_$E21` reads `unit_b`'s `ONE_RAD` and `_$E41` reads `shared`'s. Both are in the `ONE_RAD` group at +0. Expected: same. (d) The `ONE_RAD` group is not proposed. Expected: `unit_b` fails at +02, "reads a different ONE_RAD copy; that copy is in no group".

**Observable.** Per-member evidence, with the offset and both operands.

**Severity:** FALSE-MATCH. **Source:** Model B B15.

### D5. A constant with no initializer joins through its readers

**Rule.** Some constants, such as `ONE_RAD`, have real bytes on disk and no initializer. Such a copy joins a group only if two things are true. Its bytes and size equal the home copy's. The initializer of a member of a proposed group reads it at the offset where the home's initializer reads the home copy. Equal nonzero bytes alone are a suggestion, not evidence.

**Worked example.** REP. `unit_b`'s `ONE_RAD` copy at 0x440310 contains `39 9D 52 A2 46 DF 91 3F` and is read at +02 of `_$E21`, a `RAD_45` member. Expected: valid. `unit_b` also has `g_Scale` at 0x440318 with the same 8 bytes, read only by `?Clip@@YAXXZ`. A proposal adds it to `ONE_RAD`. Expected: refused, "bytes equal, but no group initializer reads it". Change one byte of `unit_c`'s `ONE_RAD` copy to `3A`. Expected: `unit_c` fails in `ONE_RAD`, at +0 with both values, and so `unit_c` fails in `RAD_45` too, under D4.

**Observable.** Evidence lists for both groups.

**Severity:** FALSE-MATCH. **Source:** Reasoned from Model B B21.

### D6. A wrong group refuses as a whole

**Rule.** If any member fails its evidence, the group is refused. The reply lists every failing member, the offset and both values. The tool does not quietly drop the failing member and adopt the rest. Nothing in the project changes, and no row changes state.

**Worked example.** REP, with `_$E31` multiplying by 90.0. Propose all four members. Expected: refused, giving `unit_c`, `_$E31`, +08, 45.0 and 90.0. The project digest is unchanged. `unit_a`'s copy is still `left-only`, not `omitted`. Remove `unit_c` from both proposals and adopt again: it succeeds with 3 members each, and `unit_c`'s rows compare as recorded.

**Observable.** Exit code, reason text, digest, row states.

**Severity:** FALSE-MATCH.

### D7. A group has one copy per module, one size, and each member's parts in its own module

**Rule.** Each of these refuses the group, and the reply gives the member: two copies in one module; a copy whose size differs from the home copy's; an initializer in a different module from its copy; a slot in a different module from its initializer; no slot reaching the initializer; a copy that is already in another group.

**Worked example.** REP. (a) Propose both `unit_b` 0x450A10 and `unit_b` 0x450A30. Expected: "two copies in unit_b". (b) Propose `unit_b`'s 16-byte `RECT_NONE` copy into `RAD_45`. Expected: "16 bytes against 8". (c) Record `_$E21` in `unit_c` while its copy is still in `unit_b`. Expected: "initializer in unit_c, copy in unit_b". (d) Remove slot 0x450108. Expected: "no slot reaches `_$E21`". (e) Put 0x450810 in both `RAD_45` and a second group. Expected: the second proposal is refused.

**Observable.** Reason text per case. Digest unchanged.

**Severity:** FALSE-MATCH. **Source:** reasoned (every module that includes the header gets its own copy, initializer and slot).

### D8. A copy written outside its initializer is not a constant

**Rule.** A member's copy may be written only by its own initializer. If any other code in the original writes it, the group is refused. The rebuilt's single definition could not reproduce a per-module change.

**Worked example.** REP. Add `DD 1D 10 0A 45 00` (`fstp qword ptr [0x450A10]`) to `unit_b`'s `?Clip@@YAXXZ`. Expected: refused, "unit_b's copy is written at 0x402210, outside `_$E21`". Change it to `DD 05 10 0A 45 00` (`fld`, a read). Expected: valid.

**Observable.** Reason text that gives the writing site.

**Severity:** FALSE-MATCH. **Source:** reasoned.

### D9. Names suggest a group; they never prove one

**Rule.** The tool may suggest groups from what the mapping says, such as local copies of one name and size. It uses no built-in list of constants, name patterns or byte patterns. Validation uses D2 to D8 only. Renaming everything consistently changes no verdict.

**Worked example.** (a) Rename `RAD_45` to `K_0017` in the mapping and in every rebuilt object. Expected: the same groups validate, with the same verdicts on every surface. (b) Give each copy a different local name and propose the same four members. Expected: valid; names are not evidence. (c) Four copies share the name `RAD_45`, and `_$E31` multiplies by 90.0. Expected: refused, as in D6.

**Observable.** Reports with names masked out are equal in (a). Adoption results in (b) and (c).

**Severity:** FALSE-MATCH. **Source:** Reasoned.

---

# 2. Policy and home

### D10. A Single policy has one home, inside the group

**Rule.** The policy specifies exactly one home, and the home is a member. The home is part of what is reviewed. Changing the home makes the old review no longer apply (D20).

**Worked example.** REP. A policy with home `unit_d`, which has no member: refused. A policy with two homes: refused. Adopt with home `shared`, then change the home to `unit_b`. Expected: the policy is stale until reviewed again, with the reason "home changed since review".

**Observable.** Exit codes and reasons. State of the group after the home change.

**Severity:** FALSE-MATCH.

### D11. The home is compared like any other definition

**Rule.** The home copy, the home initializer and the home slot compare against the rebuilt home module's object, under Model B. A difference at the home appears once, on the home rows. Uninitialized home copies compare by storage kind and size (B39). The home difference is not repeated on each omitted member, and the omitted members do not hide it.

**Worked example.** REP, adopted. The home copy pairs with `shared.obj`'s `RAD_45`, and `_$E41` pairs with `_$E1` (Model B B50). Expected: both `matched`. Now let `_$E1` multiply by 90.0. Expected: the `_$E41` row is `differing` at +08, "45.0 against 90.0". The 3 omitted members are still `omitted`. The module and image warning counts include the home difference.

**Observable.** Home row states. Omitted row states. Warning counts.

**Severity:** FALSE-MATCH. **Source:** reasoned.

### D12. A reference to a copy compares against the home without changing its addend

**Rule.** Under an adopted policy, an original reference to any member's copy compares as a reference to the home copy, at the same addend. The rebuilt field must refer to the home's definition. The addend is never dropped or rounded to the start of the copy.

**Worked example.** REP, `RAD_45` and `RECT_NONE` adopted. (a) `unit_a` at 0x401202 points at `unit_a`'s copy +0. The rebuilt field is DIR32 on `RAD_45` +0. Expected: `matched`. (b) `unit_b` at 0x402201 points at `unit_b`'s `RECT_NONE` +8. The rebuilt field is `A1 08 00 00 00`, DIR32 on `RECT_NONE`. Expected: `matched`. (c) The same with `A1 00 00 00 00`. Expected: `differing`, "+8 against +0". (d) The rebuilt field refers to `CELL_NONE` instead. Expected: `differing`, both names shown.

**Observable.** Row state and reason per reference.

**Severity:** FALSE-MATCH; FALSE-DIFFERENCE if (b) is flagged.

### D13. Adopting a policy rewrites nothing in the mapping

**Rule.** The mapping records the real origin. Adopting writes the policy and its review record, and nothing else. Every copy, initializer and slot is still in its real module. Each reference still points to its original copy with the same addend. The policy changes how things are compared, never what the mapping says the binary is.

**Worked example.** REP. List every reference with its target and addend. Adopt `RAD_45` and save. Expected: `git diff` shows only the policy records. The reference listing is identical. 0x401202 still targets `unit_a`'s copy, not the home. Withdraw and save: the digest returns to its value before adoption.

**Observable.** `git diff --stat`, reference listings before and after, digest.

**Severity:** SILENT-CORRUPTION.

### D14. A rebuilt that disagrees with the policy is reported, not absorbed

**Rule.** If the rebuilt does not match the policy, the tool says so. It never rehomes the constant silently, and never counts one rebuilt definition twice. If a non-home rebuilt object defines its own copy, that unit's copy, initializer and slot compare normally, with a policy warning.

**Worked example.** REP, adopted with home `shared`. (a) The rebuilt defines `RAD_45` in `unit_b.obj`, not `shared.obj`. Expected: the home copy is `left-only` in `shared`; `unit_b.obj`'s `RAD_45` is `right-only`; a warning says "policy home is shared; rebuilt defines it in unit_b". (b) `unit_c.obj` still defines its own static `RAD_45`, initializer and slot. Expected: `unit_c`'s rows compare against those rebuilt parts as ordinary rows, not `omitted`, with the warning "group RAD_45 is Single, but unit_c's object has its own copy". (c) Two rebuilt objects both define a global `RAD_45`. Expected: a duplicate warning, and the home pairs only with the object in the home module.

**Observable.** Row states, warning text, warning counts.

**Severity:** FALSE-MATCH. **Source:** reasoned.

---

# 3. Omitted members and accounting

### D15. Omitted copies, initializers and slots are not missing

**Rule.** Under an adopted policy, subject to D14, each omitted member's copy, initializer and slot is `omitted`, with a reason that gives the group and the home. None of them is `left-only`, `not compared: no rebuilt object`, or counted as not built.

**Worked example.** REP, adopted. `unit_a`'s rebuilt object has no copy, no `_$E11` and no slot. Expected: three `omitted` rows, "Single policy RAD_45, home shared". Before adoption the same rows were `left-only` (copy and initializer) and `differing` (`unit_a`'s slot contribution). Withdraw: they return to those same states.

**Observable.** Row states and reasons, before, during and after adoption.

**Severity:** FALSE-DIFFERENCE.

### D16. Omitted bytes still count, once, in the byte categories

**Rule.** Omitted bytes are still in the file's totals. They sit in their own category, shown on its own line. They are never dropped from the total and never added to `matched`. Adoption moves bytes between categories and changes no total. The byte categories still sum to the mapped total (B56).

**Worked example.** REP. `unit_a`'s omitted bytes are 8 (copy) + 19 (initializer) + 4 (slot) = 31. Before adoption: `unit_a`'s total mapped bytes is T, with 31 of them `left-only` or `differing`. After: the total is still T, the omitted line shows 39 (31, plus 8 for `unit_a`'s `ONE_RAD` copy), and none of those 39 bytes is in `matched`. `matched` grows only by rows that really match, such as `?Turn@@YAXN@Z` once 0x401202 matches (D12). Image level: the omitted line shows 117: 93 for `RAD_45`'s 3 omitted members, plus 24 for `ONE_RAD`'s 3 omitted copies. The sum of all categories equals the mapped total, before and after.

**Observable.** Sum the categories at module and image level. Compare with the mapping's byte count.

**Severity:** SILENT-CORRUPTION; FALSE-MATCH if omitted bytes are counted as `matched`.

### D17. Omitted slots do not count against the slot list

**Rule.** The `.CRT$XCU` list is compared after removing omitted slots from the original side. The count rule and the order rule apply to the slots left in the list. A slot that is not omitted and has no rebuilt counterpart is still a real difference. Order in the list is real (Model B B50).

**Worked example.** REP, adopted. The original list has 5 slots, and 3 are omitted. Remaining: `_$E22` (`unit_b`), `_$E41` (`shared`). Linked rebuilt list: `unit_b`'s `g_Table` initializer, then `shared`'s `_$E1`. Expected: `matched`, no count warning. Unit level: `unit_b`'s contribution has 2 original slots and 1 rebuilt slot; with 1 omitted, it is `matched`. Now swap the two rebuilt slots. Expected: `differing`, both flagged. Now drop `unit_b`'s `g_Table` slot from the rebuilt. Expected: `differing`, "1 slot missing: `_$E22`". At scale, with figures measured on one real binary: 3,589 original slots, about 291 rebuilt, every group adopted. Expected: no count refusal.

**Observable.** Slot list state, count text, flagged entries.

**Severity:** FALSE-DIFFERENCE; FALSE-MATCH if a remaining slot's order or absence passes.

### D18. Without an adopted policy, nothing is grouped

**Rule.** A candidate or unreviewed group changes no state, score or total. Its rows compare as recorded. The tool may show a suggestion, labelled as one. A mapping that records every copy in its original module, with no adopted policy, shows more `left-only` and `differing` rows than it did while it recorded one shared definition. That is the honest result, not a fault.

**Worked example.** REP, `RAD_45` proposed but not adopted. Expected: `unit_a`'s copy and `_$E11` are `left-only`, 0x401202 is `differing` ("original points at unit_a's copy; rebuilt names RAD_45 in shared"), and a suggestion "adopt group RAD_45" is shown. Every number equals the same report with the proposal deleted, apart from the suggestion.

**Observable.** Compare the reports with and without the proposal.

**Severity:** FALSE-MATCH. **Source:** Reasoned.

---

# 4. Masks and staleness

### D19. Masks are for reporting only

**Rule.** A mask cannot make a member valid, cannot turn a group into an adopted one, and cannot turn any row `omitted`. Group evidence uses raw comparisons only. A mask on a row under a policy changes that row's reported value, never its raw state. `omitted` is not a mask: removing every mask changes no `omitted` row.

**Worked example.** REP, `_$E31` multiplying by 90.0, and a mask over +08 of `_$E31`. Propose the group. Expected: still refused, at +08. Adopt both groups without `unit_c`, then mask 0x401202 in `unit_a`. Expected: the row is still `matched`, raw and reported, since a mask on a matched row changes nothing. Remove all masks: every `omitted` row is still `omitted`.

**Observable.** Adoption result. Raw and reported columns. Report with masks removed.

**Severity:** FALSE-MATCH. **Source:** Model B B29, B68.

### D20. A stale policy refuses

**Rule.** A policy is valid only for what was reviewed: the member list, the home, each member's copy place and size, each initializer's bytes and fields, each slot, and every group it reads (D4). If any of these changed since review, the policy is stale and is not applied. Its omitted rows and the references compared through it become `not proved`, with a reason that gives the group and what changed. A stale policy never yields `omitted` or `matched`. The warning is visible and counted at module and image level. A new review restores it. A change only in the rebuilt objects is an ordinary comparison result, not staleness.

Names are not on that list. Renaming a module, a unit, a copy or an initializer leaves the policy current. So does removing a range row, which is history, or editing an allocation that neither owns nor overlaps a copy, a role or a field the group reads. An allocation that overlaps one of them counts, because validation reports overlapping allocations but does not refuse them.

The policy record stores three digests of what was reviewed. Records written by 0.4.1 and earlier use the first formula (generation 1), which also covered names, range rows and every allocation in the project. Such a record is still checked with that formula and is valid until a real change. All three digests must come from one formula. The record is never rewritten on its own. A person runs a refresh (`diffzilla replicated --refresh`, or **Refresh fingerprints** in the Replicated groups window), which rewrites each record that is still current into generation 2. A stale record is refused. The refresh is one undoable edit, written by Save, and no row in any report moves.

The stale reason says which kind of fact changed: members, places, sizes, bytes, allocations, alignments, allocation fields (module, section, kind, COMDAT and source), symbol fields (binding, kind, value, type, catalog and source), roles or references. A file saved before alignments and the two kinds of field were added still gives the old values of the other kinds. The review of a group gives each changed value, old and new, for example `size ?Y@@3NB (copy-y-left): was 8, now 4`. The record stores only digests, so the old values come from a file this machine saved when the policy was adopted, refreshed or reviewed as current, in the project's `.local` folder. Without that file, the reason gives the part of the review that changed and says that the old values are not available.

A real change, such as a new module that includes the header or a module split, can make every policy stale at once. A person can then re-adopt the stale ones together: `diffzilla replicated --all --readopt`, or **Re-adopt stale choices** in the Replicated groups window. Only groups with a recorded policy take part. D21 gives the rule.

**Worked example.** REP, `RAD_45` and `ONE_RAD` adopted. (a) Edit the mapping so `_$E31`'s field at +08 points at 0x440028. Expected: `RAD_45` is stale; `unit_c`'s rows and every reference to any `RAD_45` copy read `not proved`, "policy RAD_45 is stale: `_$E31` changed since review". (b) Undo, then withdraw `ONE_RAD`. Expected: `RAD_45` is stale too, "reads group ONE_RAD, which changed". (c) Undo, then recompile `shared.obj` with a different `_$E1`. Expected: `RAD_45` is not stale; `_$E41` is `differing` under D11. (d) Close and reopen after (a). Expected: still stale. (e) Undo, then rename `unit_a`, rename `_$E31`, and move two 4-byte alignment fills between two modules that have no copy. Expected: neither policy is stale.

**Observable.** Row states and reasons. Warning counts at each level.

**Severity:** FALSE-MATCH. **Source:** Model C C26.

---

# 5. Review

### D21. Review is per group, and the preview tells the truth

**Rule.** One review approves one whole group, not each copy. The review shows the home, the member count, any failing members first, the number of slots omitted, and every row and score that will move. Preview changes nothing. Adoption gives the same result as the preview.

Re-adopting stale policies together follows the same rule. It covers only groups a person has already adopted, and reviews each again with its recorded home, policy and acknowledgements. Each review that passes is adopted in memory, and passes repeat until one adopts nothing, so a group is adopted after the groups it reads. The preview runs the same passes and lists each group: current, re-adopted (in which pass, after which groups), waiting for a group it reads, or refused with the reason. The edit is what the preview listed, as one undoable edit. A new group is still reviewed and adopted on its own.

When adopting one group is refused because its role comparison differs while it reads a group with no current single policy, the refusal says which group to adopt first.

**Worked example.** REP. Preview `RAD_45` with `ONE_RAD`. Expected: "RAD_45: 4 members, home shared, 3 omitted, 3 slots omitted" and "ONE_RAD: 4 members, home shared, 3 omitted"; `RAD_45`'s 9 omitted rows and `ONE_RAD`'s 3 from `left-only` or `differing` to `omitted`; and 0x401202 from `differing` to `matched`, with the module score change. The digest is unchanged. Adopt. The report's changes match the preview's list. At scale: a header of 19 constants with about 3,300 copies needs at most 19 reviews.

**Observable.** Preview list compared with the diff of reports before and after adoption. Digest after preview. Count of approval steps.

**Severity:** MISSED-WARNING.

### D22. An agent may propose a group, never approve one

**Rule.** Through the service, an agent may propose a group: members and home. It cannot mark a group reviewed, adopt it, re-approve a stale one (alone or with the others), refresh a record's digests or change a review record. A proposal from an agent has no effect until a person reviews it. Anything without a person fails closed.

**Worked example.** An agent's draft proposes `RAD_45` and publishes. Expected: the project contains a candidate; every verdict is as in D18. A draft that also writes a review record for `RAD_45`: the publish is refused, or the record is not honoured; either way, no verdict changes. The command line adopting with no review step and no person: refuses, non-zero exit, digest unchanged. A person reviews the candidate in the window and adopts: now it takes effect.

**Observable.** Publish reply, verdicts, exit code, digest.

**Severity:** UNREVIEWED. **Source:** Model C C56.

### D23. Adopting and withdrawing are edits

**Rule.** Adopt and withdraw are ordinary edits: one history step each. Each is written only by Save, never automatically. Undo restores the same digest and verdicts as before. Export after Undo gives the same bytes as before adoption.

**Worked example.** REP. Note digest D0, the report R0 and an export E0. Adopt `RAD_45`: history depth grows by one, the session is unsaved, no file changes. Undo: digest D0, report equal to R0, export byte-equal to E0. Redo, Save, then withdraw and Save: digest D0 again.

**Observable.** Digest, history depth, unsaved marker, report and export comparisons.

**Severity:** SILENT-CORRUPTION. **Source:** Model C C19, C21.

---

# 6. One verdict everywhere

### D24. The unit, image and linked reports agree

**Rule.** For every original row, the unit report, the image report and the linked report give the same state, the same byte category and the same reason. No surface ignores an adopted policy. No surface applies a stale or unreviewed one.

**Worked example.** REP, adopted. Expected on all three: `unit_a`'s copy, `_$E11` and slot `omitted`; 0x401202 `matched`; `_$E41` `matched`; the slot list `matched` after D17; the omitted line 117 bytes. In the linked image, the rebuilt has one `RAD_45` at its own address; `unit_a`'s copy pairs with nothing there and is `omitted`, not `left-only`. Then make the policy stale as in D20(a). Expected: all three show the same `not proved` rows with the same reason.

**Observable.** From each surface, build a table of original address, state, category and reason code. The tables are equal. Repeat in the stale case.

**Severity:** FALSE-MATCH.

### D25. The package and export give the same verdict and the real origin

**Rule.** A package records the policy and its review state, so that opening it elsewhere gives the same verdicts as D24. A package made under a policy that is now stale shows it as stale. Ordinary export cuts objects from the mapping. Every copy, initializer and slot goes to its original module, so the round trip still gives the original's bytes (C39). The package comparison pairs the home initializer through its slot and reports as omitted the non-home copies, initializers and slots that the adopted policy omits (D11, D15, D17). Any group status in an export report agrees with the other reports. The [replica package profile](../reference/export-package-features.md#replicated-definitions) is a separate export form for the data-only Single groups it supports: it leaves each omitted copy out of its unit and routes the references to the home definition. When export cannot apply a review, it reports why and uses the original layout for that group.

**Worked example.** REP, adopted. Make a package and open it on a second machine: the table from D24 is equal. Export: `unit_a.obj` still defines its copy, `_$E11` and its slot; linking all exported objects in recorded order gives `SAMPLE.EXE`. Compare the exported objects with the rebuilt ones: the same rows are `omitted` and `matched` as in D24. Make the policy stale, then export: the export report says the policy is stale, and no group claim reads as verified.

**Observable.** The D24 table from the package. Object symbol listings. `fc /b` of the relinked image. Export report text.

**Severity:** FALSE-MATCH.

### D26. Size never refuses and never changes a verdict

**Rule.** A group of 305 members, 19 groups with about 3,300 copies, and a slot list of 3,610 entries can be listed, previewed, adopted and compared. No size limit refuses them. These figures are sizes measured on real projects, given as examples of scale. They come from other measurements than the 3,589 slots in D17. If a performance limit stops a comparison, the affected rows are `not compared: over the limit`, never `omitted` or `matched`.

**Worked example.** Generate REP-LARGE: 300 modules, 19 constants each, 5,700 copies, a slot list of 5,800. List, preview, adopt every group, compare. Expected: no refusal; the byte categories sum to the mapped total; the D24 table agrees across the three reports. Lower any cap the tool has below the fixture's size. Expected: the rows past it say so and count apart, and no verdict changes for the rows within it.

**Observable.** Exit codes, totals, cross-surface tables.

**Severity:** REFUSAL; FALSE-MATCH if a capped row reads `omitted`. **Source:** Model C C51, C54.
