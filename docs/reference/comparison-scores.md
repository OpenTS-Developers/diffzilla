# Comparison scores reference

This page lists what each score, criterion, progress figure and chip means, its report value, and the rules for padding, numbered names, sizes settled by layout and data statistics. For an introduction, see [How scores work](../manual/compare-scores.md). Masks, sources and refresh rules are in the [comparison workspace reference](comparison-workspace.md).

## Scores

| Label on screen | Report value | Meaning |
|---|---|---|
| **Match** | `strict_percent` | The strict score. It compares everything the enabled criteria cover. |
| **Match, excusing mapping** | `code_only_percent` | The code-only score. It also excuses differences that a mapping reference could explain arithmetically. Such a cause is a suggestion to review, not proof. |
| Score with padding counted | `strict_percent_with_padding`, `code_only_percent_with_padding` | The same scores with padding counted. See [Padding](#padding). |

- **Code** is scored like the objdiff fuzzy match. The method is based on objdiff, but the percentages are not a copy of objdiff's. Rows pair as described in [How rows line up](../manual/compare-scores.md#how-rows-line-up).
- **Data** is scored as the share of equal bytes, compared by position. A relocated word compares as a reference to a symbol, not as raw bytes.
- **Rounding.** The display never rounds an imperfect result up to 100%. Reports and threshold checks use the unrounded values.
- **Score colour.** Green at 100%, blue when partial and red when low. The colour describes the score only; open questions are shown by chips and, in lists, by an amber dot beside the percentage.
- **Thresholds.** `--fail-under` checks the strict score, or the code-only score with `--score code-only`. It does not use the progress figures below. A result that is not ready for a threshold, such as an incomplete comparison, fails it. See [Thresholds and exit codes](diff-command.md#thresholds-and-exit-codes).

## Criteria

The checkboxes in **Options…**, and **Comparison defaults** in the [Settings window](../manual/project-settings.md#settings-window), set what two relocated fields must agree on. Both use the same labels. The first three are under **Relocations match by**, the rest under **And must also match in**.

| Checkbox | `diff.toml` key | Rule |
|---|---|---|
| **Relocation target name** | `name` | Both relocations use the same raw linkage name. |
| **Mapped address** | `mapped_address` | Both resolve to the same original-image address, through the mapping, or the same fixed absolute value. COFF section offsets are not image addresses. A native contribution anchor's generated name, `__diffzilla_anchor_ID`, identifies `anchor:ID`; a competing mapped symbol or observed alias makes that address ambiguous. Real COFF absolute values do not change. |
| **Data value** | `data_value` | Both targets have the same value. It is not available for new selections until both target values can be read. If a saved configuration has it on, it is still used, and a missing value makes the comparison unfinished instead of turning the criterion off. |
| **Addend** | `addend` | Both use the same addend, and the same value when both are absolute. |
| **Section** | `storage` | Both targets have the same kind of storage. A code section is code storage for this check even when the selected bytes are data. |
| **Relocation type** | `type` | Both use the same COFF relocation type, such as DIR32 or REL32. |
| **Relax externals** | `relax_externals` | Skips the **Section** check when one side has only an undefined reference and the other defines the target. It also applies to weak fallback storage. |

- **Numbered code labels.** For a DIR32 pointer to a static or label symbol such as `$L122479` in code, the comparison reads the destination as a function plus a byte offset. Only `$L` followed by decimal digits qualifies. The label and the destination after adding the addend must both lie inside the function's stated size. The original must have an accepted pointer to that function or its allocation anchor. The comparison uses the function pair, including a saved pair, even if the function itself differs. For example, `_WinMain@16+0x2611` and `_WinMain@16+0x2630` differ by 31 bytes. If either function is uncertain or the pointer goes one byte past the last byte, the ordinary relocation rules apply.
- **Rebinds.** A rebind that you make can leave a destination unchanged while changing its anchor and addend expression. The strict score reports those expression differences, and the code-only score can show the arithmetic-compatible mapping cause for review.
- **`fs:[0]`.** Direct `MOV` accesses to `fs:[0]` can explain a missing `__except_list` absolute reference. The strict score still flags the field. The code-only score recognizes the tested VC5/VC6 form using the project's compiler profile or a real COFF ABS-zero record. Packages do not inherit the open project's compiler. Other FS or GS accesses, zero-valued data and rejected fields do not qualify.
- **Temporary changes.** Checkbox changes apply to the page only. **Compare > Set as project default** applies them, with the padding policy, as one undoable settings edit from a current applied-source result; Save writes it. **Use project defaults** returns to the selected source's settings. The **Ignore masks** checkbox in **Options…** is temporary, and **Set as project default** leaves it out. The saved mask policy is the **Ignore masks** checkbox under **Comparison defaults** in Settings; see [Turning masks off](comparison-workspace.md#turning-masks-off).
- **GUI and CLI.** Saved criteria apply to both the GUI and the CLI.

## Padding

### Padding policy

The padding selector in **Options…**:

| Choice | CLI | `diff.toml` value | Rule |
|---|---|---|---|
| **Ignore** (default) | `--padding ignore` | `ignore` | Scores content without padding that the inputs declare on their own. |
| **Report layout findings** | `--padding report` | `report` | As **Ignore**, and reports padding differences as layout findings. |
| **Include padding** | `--padding objdiff` | `objdiff` | Scores every byte that was read. Wider extents that objdiff would infer are not available. |

- **Both scores.** The Symbol page shows both the content score and the physical score when their scopes differ.
- **Show padding** (`--show-padding`) shows physical rows without changing scores or mapping data. Padding tokens are dimmed in Hex, Words and Strings.
- **Project default.** Policy changes apply to the page until **Set as project default** writes one undoable configuration edit. The project setting is `padding` in `diff.toml`.
- **JSON fields** and how masks combine with padding are in [Padding and data scope](diff-command.md#padding-and-data-scope).

### Padding after a symbol

A function whose size nothing states has an inferred end: the next symbol in a mapping, or the last byte its section explains in an object. That end can include padding.

- **Code.** Every page of the comparison workspace, the project report and `--all` leave out trailing `CC`, `90` and `00` bytes, down to whichever side's code ends later. A 0x20-byte function followed by 12 `CC` bytes compares as 0x20 bytes against a rebuilt body of 0x20, and as 0x24 against a rebuilt body of 0x24.
- **Watcom code.** In a project with a Watcom compiler, whole instructions fill the end: `90`, `8B C0` and `8D 40 00` up to a multiple of 4, and in the compiler's libraries also `8B D2`, `8B DB`, `8B C9`, `8D 52 00`, `8D 54 22 00`, `8D 44 20 00`, `8D 80 00000000` and `8D 92 00000000` up to a multiple of 16. In the original, fewer than 16 zeros of the linker can follow, or be there alone, up to a multiple of 4. They are left out on both sides, also when the size is recorded, but only if the code before them does not run into them and nothing refers or jumps to them. The same instructions elsewhere, such as in front of a loop, are compared.
- **Rebuilt data.** Nothing in the bytes of rebuilt data says where it ends, so it goes by the size the mapping states. A symbol mapped at 9 bytes that runs on to the next symbol 16 bytes later compares as 9 bytes when the other 7 are zero, have no relocation, and only fill up to the section's alignment. Data with no mapped size, or a size from a debug type, is compared as it is.
- **Zero tails.** A zero tail with full backing, after a smaller rebuilt size that the object states, can also be left out of the content percentage, but its size is still unconfirmed. Crossing numeric fields, or numeric fields that you rejected, prevent this.
- **Never left out.** Bytes a reference points into are never left out, and a recorded size is used as it is.
- **Switch selector tables.** A two-level switch can end in a byte table whose last selectors are `00`. In an original function with an inferred end, these bytes stay in the comparison when the function's own bounds check proves the table's length: on every path to the byte load, an unsigned compare limits the index to the table, every byte selects a slot of the jump table, and every slot is an instruction of the function. A table that would run past the next symbol is not proved. The row says where the table ends and that its bounds check proved it, or why it was not proved. Padding after the table is still left out, and the end is still inferred.
- **Still unconfirmed.** Leaving padding out does not prove where the symbol ends, so most of these rows still read **size unconfirmed**. This is so for data with a zero tail left out, and for code when your object's size is also a guess. In BSS every byte is zero, so a rebuilt array one element too long can read as a match with that chip beside it.
- **Settled code.** Code is the exception when the original's end is inferred and your object states its size. If the sizes are equal once the padding is left out, and the comparison finds no difference, the size is settled: `extent_settled_by` is `sizes-and-bytes` and the row has no **size unconfirmed** chip.
- **Numbered symbols.** A compiler-numbered symbol paired by links is the exception: the links prove which one it is, so once the sizes agree its size is settled.
- **Layout.** The padding still takes up room. When it moves what follows, the linked **To do** lists the symbol as **padding or size differs**.
- **NULs and no-op instructions.** Embedded NULs do not end an object. Instructions with no effect are code unless a reviewed storage declaration marks them as padding.

| Report value | Contains |
|---|---|
| `padding_left_out` | The padding bytes left out of the score. |
| `strict_percent_with_padding` | The strict score with padding counted. |
| `code_only_percent_with_padding` | The code-only score with padding counted. |

## Progress figures

The Project page headline, the Project page **Objects** tab, the mapper's **Objects** panel and the Linked exe page summary show these figures. Reports give them under `measured` and `measured_data`, beside the strict numbers.

| Label on screen | Report value | Meaning |
|---|---|---|
| **Code fuzzy** | `measured.match_percent` | The size-weighted match of all named program code. |
| **Code exact** | `measured.exact_code_percent` | The share of named program code bytes that are in exact functions. |
| **Functions exact** N of M | `measured.functions_exact` (also `measured.confirmed`) of `measured.functions` | Functions at 100% with nothing left to check, out of all counted functions. |
| — | `measured.functions_at_100` | Functions at 100%, whatever their state. |
| **exact** (line under the headline) | `measured.confirmed` | The same count as **Functions exact**. |
| **may change** | `may_change` | Functions whose score can still change, because a size is unconfirmed or the comparison stopped short. |
| **Data** P · K of L exact | `measured_data.percent`, `measured_data.exact`, `measured_data.symbols` | Equal bytes in all named program data, including data not in any object, and how many data symbols are exact. |

- **What counts.** A function that the mapping has and no object defines counts at 0%, so **Functions exact** includes functions not in any object. Data no object defines counts the same way in **Data**. A name that no object defines is not counted when it starts where an object defines another name, or when it has no size and no contribution and starts where another name has either: it is a second name for the same bytes, such as a vector deleting destructor that the linker resolved to the scalar one. A rebuilt definition with no counterpart in the original is not counted. A function with no score or no size is not counted in the percentages.
- **Unreadable inputs.** Symbols of objects that could not be read (the **unreadable** chip) are left out of the totals; the table lists those objects.
- **Numbered cleanups.** Compiler-numbered code paired by references (`pairing_rule` `link`) counts toward the code bytes, and not as a function.
- **Certainty.** **exact** and **may change** say how sure the figures are; they never lower them.
- **Objects with no score.** An object that nothing could score is listed apart, not counted as zero.
- **Separate figures.** Libraries and code made by the linker have their own figures.
- **Selected inputs.** When a comparison covers only some inputs, the figures cover those inputs, and the Project page summary line reads **not in any object: not counted**.
- The Project page headline tooltip states these rules on screen.

## May change chips

A **may change** chip in the header of the Symbol page says that the score is not final. The chip shows its first reason; its tooltip lists every reason. A filled amber chip means the score cannot be relied on yet. An amber outline means the score is valid with a qualification.

| Chip | Report value | Meaning |
|---|---|---|
| **comparison unfinished** | `incomplete`, `unresolved` | Unsupported input, missing bytes, an instruction that could not be decoded, or a work limit stopped the comparison. Filled chip. |
| **size unconfirmed** | `extent-unconfirmed` | One side does not state where the symbol ends. A high score does not show that the size is right. See [Sizes settled by layout](#sizes-settled-by-layout). |
| **trailing padding** | None: the Symbol page works it out from the rows shown | Every difference is `nop` rows past the end of the rebuilt function, inside a size recorded for this symbol. A recorded size is used as it is, so these rows count against the score. |
| **only numbered names differ** | None: the Symbol page works it out from the rows shown | Every difference is between compiler-numbered names whose data differs or could not be read. See [Numbered names](#numbered-names). |

Every on-screen state and its report value is in the [state labels table](glossary.md#states).

## Numbered names

Compilers number the names of literals, temporaries, exception cleanups and static guards, such as `$T43391`, `$SG77`, `$L51` or `?$S164@?1??Occupy_List@AnimClass@@UBEPBVCell@@_N@Z@4EA`. Every build renumbers them, so a number does not identify a definition.

### Pairing by references

The Symbol page and the object and linked reports pair numbered names by what refers to them. A function that pushes `$T21147` in the original and `$T21056` in the rebuilt object pairs those two, and they show as one row. The row opens both sides, and its tooltip shows the rebuilt number.

- **Matching references.** A reference to a numbered name matches a reference to another numbered name, a pooled string (`??_C@...`) or an exported anchor when the data they point at matches, over the width the instruction reads. If the data differs, the row differs. If the data on either side cannot be read, the row is a difference and says so.
- **Static guards.** A guard is the flag byte that says a function's static locals are set up. Its name is a number the object counts, then the function: `?$S164@?1??Occupy_List@AnimClass@@UBEPBVCell@@_N@Z@4EA`, with a leading `_` in a VC6 object. The function after the number must be the same on both sides, so a guard never pairs with another function's guard. The number says nothing. A reference to a guard matches a reference to a guard with another number when, in that function, the aligned instructions always pair those two guards with each other and with nothing else. When the original's first guard is `$S161` and the rebuilt object's is `$S162`, a rebuilt `$S162` that is the second guard on the original's side does not match because of its number.
- **Statics.** A relocation to a static can match when the two names share a stem and differ only in the final `$S` number. For a function-local static, the mangled stem includes its scope. For a file-scope static, the mapping and the rebuilt object must put it in the same module. The storage, relocation type and addend criteria still apply.
- **Unpaired numbers.** A number that nothing leads to is not paired and shows on the side that has it, even when the other side uses the same number for something else. A saved pair can still pair one.
- **Placed elsewhere.** When a link places a rebuilt definition at another address, its row reads **elsewhere**, and the tooltip gives the address and the symbol there, if any.
- **Partial reads.** A function can read 100% while the rest of the data it refers to differs, because the instruction reads only part of it. The Project and Object pages compare all of it; see [Numbered data](#numbered-data).
- **Command line.** `diff --unit` and `diff --all` pair numbers by references. `diff --symbol` compares one symbol without following links, so it pairs a number by the number and says so. See [Numbered names in reports](diff-command.md#numbered-names-in-reports).

### Numbered data

The Project and Object pages follow references from what is already paired, and compare the whole numbered definition they lead to instead of the few bytes an instruction reads. They do this even when the mapping has the same number. For example, a rebuilt function has `push offset $SG812` where the original has `push 0x4042a0`, so `$SG812` belongs at `0x4042a0`.

- **Where a link comes from.** A relocation in a paired function or data symbol. A row gives a link only if it is the same instruction apart from the relocated field. `A1` and `8B 05` are the same load with the address at different offsets, so the operand is read through the instruction. In data, fields must be at the same offset, and the first other difference ends the links from that symbol. The address must be in the image, in storage of the matching kind, so `push 0x10` gives nothing.
- **Chains.** A linked definition's relocations link what they refer to, in rounds, until nothing new turns up. That reaches exception tables: `_find_path` to its `.text$x` stub, then `$T901`, `$T902` and `$L903`. Labels such as `$L903` have no row of their own, so a difference in one shows in the tooltip of the function that refers to it, with a chip.
- **Static initializers.** Links start from `.CRT$XCU`. When the mapping has that contribution, or lists its slots, each slot is a source by position. Otherwise an initializer is not checked, unless the mapping lists it or a paired function refers to it.
- **Numbered code.** An `_$E12` pairs with the rebuilt initializer at its slot's place, then with the one links put at its address: a wrapper's `push offset _$E13` leads to the helper it registers. Only then does it pair by its full name, and a name is refused when links put the rebuilt symbol with that name at another address, or another rebuilt initializer at this one. A refused name leaves the original's row **target-only** in the object and linked reports, with the reason. In image mode the rebuilt row is then a numbered row, and pairs by links if they lead to it. A row paired by a link has the pairing rule `link` and counts as a function. The `initializer_pairing` counts in the report say how each `_$E` paired.
- **Descriptive names.** Data with a descriptive name still pairs by name: `_gTable$S40816` identifies `gTable`. A bare number or a static guard never does, unless a pair is saved. If a link lands somewhere else, the row lists both places.
- **Static guards.** A guard pairs only by links, and only with a guard of the same function. Where the mapping has another function's guard, or another kind of numbered name, at the address links give, the link pairs nothing and the row stays **not checked**. Guards are BSS, so a linked guard reads **address only**.
- **How much is compared.** The size of a PDB type if there is one, then the length of a `??_C@` string from its name, including wide strings. Otherwise the comparison runs to the next symbol, and a `$SG` stops at its terminator.
- **Shared addresses.** Two definitions can share an address, as merged strings and folded data do. Both rows compare, and both say so. This is not a problem.
- **Scores.** Numbered data does not change the score of a function. It changes the **All symbols** and **Coverage** tabs of the Project page. A function can read 100% beside a row that says it differs, and that row's tooltip says why.

| Row | Meaning |
|---|---|
| **matched via 2 references** | Two fields lead here, and every byte and relocation is equal. |
| **differs at +0x14, via 2 references** | Linked, and the first difference is at that offset. Open the row to compare. |
| **consistent, via 1 reference** | The bytes it has match, but a pointer in it has only its own link to go on, so it is not checked. |
| **conflict: 2 addresses** | References disagree. The tooltip lists each address and where it came from. Nothing is compared, and no links continue from it. |
| **address only** | Linked, with no bytes to compare, such as BSS or an empty string. |
| **not checked: nothing refers to it** (`numbered`) | No link reached it. It counts as neither a match nor a difference. **Without unchecked numbered names** hides these rows. |

### References into a reviewed data view

A reviewed data view is part of its owner, so a reference to the view matches a reference to the owner at the same offset. A view at offset 0x3c of `gNames` and `gNames+0x3c` are the same bytes, whichever one each side uses. See [Reviewed data views](comparison-evidence.md#reviewed-data-views).

## Sizes settled by layout

A size can be a guess: the object does not say where a symbol ends, or the mapping's end was inferred. Such a row reads **size unconfirmed**, even at 100%, because the score covers only the bytes inside the guess. The Project and Object pages check each one against what comes next in the original. The check needs only the mapping, the original and the objects already read.

### When a symbol fits

- **Fit.** A symbol fits when the next mapped symbol starts where the layout says, and the bytes between are fill: zeros for data, and `CC`, `90` or `00` for code. In a project with a Watcom compiler, its [fill instructions](#padding-after-a-symbol) count too.
- **Layout within one rebuilt section.** Between two symbols of one rebuilt section, the layout is the gap the compiler left between those same two symbols.
- **Layout elsewhere.** Elsewhere the layout is the section alignment of the next symbol. Nothing but fill up to the end of an image section also fits.
- **Not next.** Labels and jump tables inside a function, and symbols at the same address, do not count as coming next.

### When a fit settles a size

Fitting alone gives a range, so it settles a size only with more proof:

- **Code** also needs a last byte that is not fill, and the same size on both sides.
- **Data** also needs a size stated by the compiler, such as a PDB type. A mapped size does not count.
- **BSS** has no bytes, so it needs a stated size and the position.

Settling a size changes no score. It lets a row that already matches read as matched, and the row's tooltip says so, with the fill it found. Fill after data, or after code whose size was not recorded, is not a difference. For code with a recorded size, fill inside that size still counts against the score, and the row suggests the shorter size.

### Sizes settled by the original's code

In a project with a Watcom compiler, a names list often gives no sizes, and code analysis alone can't say where a function ends if it has a jump or a call through a pointer. The end is then your object's, and the layout rules never settle such a size. The Project and Object pages use your object's size only as a question: does the original's function end there? All of this has to be true, and all of it comes from the original and the mapping:

- **The code ends there.** diffzilla follows the original's code from the function's start. The last instruction that it reaches ends at that place, and no jump leads behind it into the fill. Every jump through a table is known. A function can run into the next one if that one starts right there, without fill. If assembler code jumps to an address that it calculates, the places in the function whose addresses it uses are followed too.
- **Only fill follows**, up to the next function or its [jump tables](cli-mapping.md#jump-tables-in-front-of-functions). See [Padding after a symbol](#padding-after-a-symbol) for the fill. One zero in front of an even address counts too, because the linker puts it between modules, unless one module owns the code on both sides. Nothing in the original refers to the fill.
- **The next function is one.** One of these shows it:
  - Code of the original calls its address.
  - It is in Watcom's list of functions to run when the program starts or ends.
  - Code or data points to it. A slot of a jump table doesn't count, and neither does a jump, because Watcom functions jump into each other.
  - A function of your objects with that name matches the original in every byte and reference. It needs at least 16 bytes, or 4 if there is fill in front of it and nothing jumps there.

  Pointers in the function's own code don't count. A function can use the address of a part of itself.

  If the function itself jumps to that place, or to code between it and the function start behind it, a pointer or a match isn't enough, because the place can be the function's own end. The same applies if the function jumps to an address that it computes. A `ret` right after a `push` of a register, a value from memory or a relocated address is such a jump. Then only a call from another function or the start list counts. A call from the place itself doesn't, and neither does a list that the function's own code refers to, because it can be a jump table.
- **No other function is inside.** The mapping has none there, and nothing calls or points into the function, apart from jump tables and the function's own code. In an original without relocations, any four bytes that can be such an address count as a pointer.

The next function doesn't need a name in the mapping if a call, a pointer or the start list leads to it. This is common for the functions that Watcom makes to set up static objects. Data can be between the code too, so with only a pointer the bytes also have to read as a function: the code ends before the next name, nothing jumps there, and no instruction reads the place as data.

Bytes that only look like a jump or a call don't count. diffzilla follows the original's code from places that are certain, such as the entry point, and ignores what is in the middle of an instruction there. It also ignores a jump or call with a relocated address in it.

The size on both sides also has to be the same. The result isn't stored: it changes with the mapping.

One size can be a byte too long. If a function runs into a separate function that is only a `ret`, and that name isn't in the mapping, the `ret` reads as the end of the first function. Code analysis reads it the same way for a function without this check.

Other compilers put jump tables or exception handlers behind the code of a function, so there these signs don't prove its end.

A function whose size stays unknown has `size_missing`, and its tooltip says the same:

| `size_missing.reason` | Meaning | What to do |
|---|---|---|
| `unnamed-bytes` | `bytes` bytes at `rva` are not fill and belong to nothing in the mapping. | If a function starts there, add it. |
| `jump-tables` | The jump tables of the next function start at `rva` and are not recorded. | Record them with [symbol-leads](cli-mapping.md#symbol-leads). |
| `next-tables` | The recorded [lead](mapping-records.md#symbol-lead) of the next function doesn't fit its code. | Correct the lead. |
| `next-other` | The next symbol in the mapping is not a function. | Check its kind and its address. |
| `fill-used` | Something at `rva` jumps, calls or points into the fill behind the function. | If a function starts in the fill, add it. |
| `next-unclear` | The code at `rva` may call or point to the next function, but diffzilla can't follow the code there. | Add the function around `rva`, or its jump tables. |
| `next-unused` | diffzilla found no call or pointer to the next function from another function, and no function of your objects matches there. The function's own pointers don't count, and neither do its own calls if it runs into the next function. | Match the next function, or record the size if you know it. |
| `no-relocations` | The same. The original has no relocations, so pointers can't be found. | Match the next function, or record the size if you know it. |
| `own-jump` | The function jumps to the next function or into it, or to an address that it computes. It can also jump to a place behind the next function where no function starts. So the next function in the mapping, or the code at `next_rva`, could be a part of it. A call from another function shows that the next function isn't, unless this one jumps to code behind the start of that function, or of a later one, that the function there doesn't reach. Calls from the function itself, or from the code at `next_rva`, don't count. A name there, a pointer to it or a match of your own function doesn't settle this. | Record the size if you know it. |
| `name-inside` | The mapping has another function at `rva`, inside this one. | Check both addresses. |
| `start-inside` | Something calls or points to `rva`, inside the function. | If a function starts there, add it. |
| `inside-unclear` | The code at `rva` may call or point into the function, but diffzilla can't follow the code there. | Add the function around `rva`, or its jump tables. |
| `own-tables` | The function's recorded lead doesn't fit its code. | Correct the lead. |
| `code-unread` | diffzilla can't follow the function's code at `rva`. | Check the function's address, and record its jump tables. |
| `code-ends-before` | All code that the function's start leads to ends at `rva`, before the end of your object's function. Often only other functions jump to the rest. | Record the size if you know it. |
| `code-goes-on` | The original's code goes on behind `rva`, where your object's function ends. | Check the address of the next function, or add a missing one. |
| `not-a-function` | The mapping doesn't say that a function starts at the symbol. | If one does, set the symbol's kind to function. |

`next_name` and `next_rva` give the next function. `next_name` is empty for a function without a name in the mapping.

### Layout findings

What does not fit becomes a **layout finding**, and nothing is changed for it: a symbol that overlaps the next one, or a gap too big for the alignment. These are mapping work. On the **All symbols** tab of the Project page, **Gaps and overlaps in the mapping (N)** in the state box lists them, and each row's tooltip gives the amount and the neighbouring symbol.

| Report value | Contains |
|---|---|
| `layout_findings` | The list of layout findings in the report. |
| `layout_finding` | The finding on a row. |
| `fill_bytes` | The fill found after a row. |
| `extent_settled_by_layout` | Whether the layout or the original's code settled the row's size. |
| `extent_settled_by` | `layout`, `original-code`, or `sizes-and-bytes` for a size that the comparison itself settled. |
| `size_missing` | Why the original's code can't settle the size, and where. |
| `sizes_settled_by_layout` | In the summary: how many sizes the layout settled. |
| `sizes_settled_by_original_code` | In the summary: how many sizes the original's code settled. |

## Data statistics

The summary beside the data-view controls, and **View > Details**, give for data allocations and BSS:

- **Size** read on each side.
- **Bytes:** equal and compared value bytes.
- **Relocated fields:** equal and total, with each relocated word counted once as symbolic bytes.
- **Tails:** unequal tails.
- **Field differences**, split into mapping causes that are confirmed, fields missing on the target or rebuilt side, and other differences.

Rules:

- **BSS** shows reserved geometry instead of value bytes.
- **State.** The state is `exact` only when the comparison is complete, both extents are confirmed, and size, content and storage agree. Inferred ends are `extent-unconfirmed` even at 100%.
- **Masks.** Data statistics are always raw; masks do not change them.
- **Data in executable storage.** A standalone data selection in executable storage uses these counters when both inputs declare its complete data ranges on their own. A target declaration alone does not set the rebuilt layout. Mixed function and data envelopes use function measures.
- **Missing fields.** A count of missing fields is a finding to inspect, not a reason to add a relocation.
- The report counters and the order in which states take priority are defined with the report fields in the [diff command reference](diff-command.md).

[How scores work](../manual/compare-scores.md) · [Comparison workspace reference](comparison-workspace.md) · [Documentation index](../index.md)
