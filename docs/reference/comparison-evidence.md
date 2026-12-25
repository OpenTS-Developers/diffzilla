# Comparison evidence reference

This page describes how comparisons treat special inputs: compiler preimages, export packages, function-owned storage, data views, folded code, weak references, grouped sections, replicated data and compiler-generated names. Each section starts with what you see and what to do, then gives the rules. For everyday use, start with [Comparing objects and symbols](../manual/compare-objects.md). General controls and limits are in the [comparison workspace reference](comparison-workspace.md). Terms such as *strict-v2* and *compiler-basis seal* are defined in the [glossary](glossary.md).

## Compiler preimages

**What you see.** When the mapping records post-link patches (`post-link-patches = 1`), applied and saved module comparisons use the recorded [compiler preimages](glossary.md#compiler-preimage): the bytes as the compiler wrote them, before the patch. The status labels this basis **compiler preimages**, and **View > Details** identifies both the raw image and the patch set. The target column shows the restored bytes. The original PE and its SHA-256 do not change.

**What to do.** Compare as usual. If a comparison refuses because bytes are unknown, or because a storage owner or weak field elsewhere in the project does not verify, the error identifies the owner or record to fix.

**Reports.** Single-symbol CLI JSON records `byte_basis`, `post_link_patch_version` and `post_link_patch_set_sha256`. Aggregate reports record the basis in `settings` and the patch identity in `project`. Image and linked comparisons use raw bytes. A recorded patch does not enable a reporting mask or prove a relink.

### Rules: which bytes are used

- **Replaced bytes.** Known preimages replace only their recorded intersections.
- **Unknown bytes.** Unknown selected bytes make the input unavailable. They never fall back to raw bytes or zeros.
- **Reference checks.** Accepted reference intent is checked against compiler bytes; saved observations are checked separately against the original field. Rejected numeric fields are still numeric. Reserved floating-literal values also use the selected byte basis.
- **BSS** requires known zero compiler bytes wherever initialized backing exists, and still compares reserved geometry.

### Rules: proofs on compiler bytes

- **Replayed proofs.** Fold, ordinary data-view and source-classification proofs replay against compiler bytes and need their [compiler-basis dependency seals](glossary.md#compiler-basis-seal), even when the recorded bytes match the original.
- **Data owners.** Data-owner geometry can still be valid with an unknown payload that is not a reference; reading or copying those payload bytes still refuses.
- **Source classification** saves the rejected historical tuple and raw observations. Its consumer grammar and string bytes use the chosen compiler view. Its whole-file absence scan refuses unknown bytes even in headers or overlays. A source-role claim does not prove object capacity, runtime bounds or immutability.
- **Strict-v2 and comparison-v1.** Previews of [strict-v2 and comparison-v1](glossary.md#storage-proof-versions) proofs, and refreshes of existing proofs, also replay compiler code, table fields, selectors, padding and incoming references. They need fresh compiler-basis seals even for equal bytes, and still record raw observations. Their instruction and padding rules are unchanged.
- **ABS fields.** Accepted ABS fields, such as an `__except_list` reference in `fs:[0]`, treat fixed-value arithmetic and raw absolute observations separately from image addresses. Signed addends are preserved. Wrong, duplicate or crossing fields cannot prove anything. Absolute indirect calls used only for comparison still need a call-site declaration, which is not proved.
- **Storage publication.** Legacy-v1, strict-v2 and comparison-v1 storage publication and live comparisons can use changed compiler bytes after their full [native predicates](glossary.md#native-predicate) replay that view. Unknown bytes needed by code, tables, selectors, padding or relevant incoming fields refuse. An unknown header outside those reads can be left unknown.
- **Rebuilt storage.** Rebuilt COFF still needs its own storage-range proof. Ambiguous selector extents or unowned zero tails make the comparison incomplete and fail a strict 100% threshold. A legacy table edit that leaves an unused case body can also leave rebuilt storage analysis incomplete.
- **Weak records.** Supported weak declarations and scoped decisions can use compiler preimages after image-backed field and dependency checks. Replica proof records and unsupported storage or weak versions use their changed-byte and unknown-byte gates.

### Rules: weak records with post-link knowledge

- **Pending records.** Weak records can be saved as pending metadata while original observations and current intent differ. Use backed by bytes needs a separate audit of both. Pending records have no byte-proof identities and cannot authorize weak decisions.
- **Supported versions.** Live, saved and export consumers support only the records weak-external-v1, weak-reference-v1 and weak-reference-v2, with the compiler bytes they need known. Wrong words, stale observations and unknown bytes used by a field or fallback refuse. An unrelated unknown header can be left unknown.

### Rules: the patched bytes the Symbol page reads

- **Reuse.** The Symbol page reads one limited copy of the patched bytes. Ordinary mapping and comparison-preference edits reuse it; changes to native records replace it.
- **Verification.** Before using it, diffzilla verifies every legacy-v1, strict-v2 and comparison-v1 storage owner, every weak projection and every ordinary weak expression that you entered against the same bytes. An invalid owner or weak field can therefore block a compiler-byte comparison elsewhere in the project; the error identifies the owner or evidence record.
- How the copy is checked and cleared is in [Comparison internals](../development/comparison-internals.md#compiler-preimage-checks).

## Export packages

**What you see.** The Symbol page compares a package symbol with a rebuilt object; the source reads **Export package (read-only)**. Mapping repairs are off. How to open a package is in [Compare an export package](../manual/compare-other-inputs.md#compare-an-export-package).

**What to do.** Use the package comparison to review a package against your object. To check that the package reproduces its mapping, use the export verifier with the saved mapping and the original PE.

### Rules: what is read

- **Revision.** Only revision 2 packages are supported; an older package is refused and must be exported again.
- **Read once.** The Symbol page reads the package and its joins once, as fixed input. Unsaved mapping edits do not change its bytes or decisions, and a change to the package on disk is not noticed on its own. F5 or switching back to diffzilla reads the package and the object again, whether or not they changed.
- **Other applications.** While another application is active, a package read or comparison that is running finishes, and nothing new starts. The focus change alone does not mark the rows out of date. A refresh you ask for waits, and the status reads **This refreshes when you come back to diffzilla.** When you come back, a comparison that is still running stops and starts again from the new read. See [Switching to another application](comparison-workspace.md#switching-to-another-application).
- **Builds.** While a build you approved in diffzilla runs, the package and the object are not read and no package comparison starts.
- **Failed reads.** While the package is read again, and after a read fails, the earlier copy is not available for navigation.
- **Defaults.** Package mode starts with default criteria and uses no project criteria, aliases, object paths, saved pairs, masks or discovery suggestions. It never inherits the original compiler profile.

### Rules: what is verified

- **Show in mapper** needs an attached image with the package's image hash and base. Matching that identity does not verify the reconstructed package bytes.
- **Raw-byte packages.** The optional `--image` check of the CLI verifies selected initialized bytes. Compiler-preimage packages need the separate export verifier, with their saved mapping and original PE.
- **Constant values.** Partial raw-byte packages may lack original constant values; the CLI can supply them with `--image`. An original PE alone cannot supply restored compiler values for a compiler-preimage package.

### Rules: storage and extents

- **Storage ranges.** Package storage ranges show pointer words, selector bytes and padding as data, not instructions. Their comparison footprint is separate from the executable byte count. Informational evidence labels appear in **View > Details**. Index domains and indirect call sites used only for comparison are not proved.
- **Data owners and views** use their declared logical extents. **View > Details** identifies the shared allocation and view offset. Unknown view extents are unconfirmed and provisionally limited by the owner. A view that includes only part of a relocated word shows the original bytes but is incomplete for symbolic comparison. BSS views compare geometry without making up bytes.
- **Pointer tables.** The object the package was compared with can use the package's checked declarations. A different rebuilt object can work out its own pointer-table layout from COFF code, relocations and limited section and function geometry. The analysis follows reachable instructions and pointer-table destinations, rejects overlapping or unexplained bytes and code references into data, and labels limited filler gaps that nothing refers to. It does not copy target ranges or certify runtime index domains. Unsupported selectors, ambiguous ownership and other layouts are incomplete. A changed timestamp alone does not defeat proof from the object itself.

## Rebuilt code extents

**What you see.** Rows in filler gaps that nothing refers to are still shown, and a changed byte in them still lowers the strict score. Select a row to see whether it falls in such a gap. These rules apply to any rebuilt COFF function that diffzilla analyses. Only a package comparison can also reuse the package's checked declarations.

### Rules

- **Filler gaps.** Successful COFF analysis of the object on its own records the offsets and lengths of limited filler gaps that nothing refers to. CLI JSON gives them as `target_unreachable_filler` and `base_unreachable_filler`. The rows contribute every byte. These facts do not set a function boundary or an alignment.
- **Padding** after the last instruction of a function with no stated size follows the [padding rule](comparison-scores.md#padding-after-a-symbol).
- **Declared size.** For a code-only scope with a COFF function size, that boundary is used even when its allocation contains more filler. Control flow across the declared boundary makes the comparison incomplete and needs review.
- **Static functions.** The size in the function-definition auxiliary record of a static function (storage class 3) is used like that of an external one, as long as the function then ends inside its section and no later than the next function starts. Visual C++ 6 writes that size without the filler after the function, and with a jump table inside it. When the size fails one of these checks, the object is still read, the function's end is inferred, and **View > Details** gives the size and the check it failed. An auxiliary size of zero counts as no size. Section symbols, `.bf` and `.ef` records and static data are never read this way.
- **Own COMDAT.** A unique function in its own COMDAT can set a code extent even without a size auxiliary record. Every byte must be explained by control flow, by code between two instructions that nothing jumps to, or by limited filler. Filler inside the function is still shown and contributes its bytes. Ordinary data without a logical extent is unconfirmed.
- **Function-relative expressions.** For supported pointer-table layouts, COFF section anchors and local label records within the rebuilt function use function-relative expressions. The comparison uses the existing linkage names for named static data, external symbols and value-named literals. A `$L` prefix alone has no effect. **View > Details** labels the normalization, and the object read still contains its raw records.
- **Calls and jumps with no relocation.** ML and TASM write a `call`, `jmp` or conditional jump to a label in the same section as a 32-bit displacement with no relocation. When the destination is outside the rebuilt function, the comparison reads that operand as a REL32 reference to the symbol that starts there, preferring an external to a static label; two different names there leave it a number. When no symbol starts there, and the last symbol before the destination is a function or external, the destination reads as that symbol plus the offset, unless that is the compared function itself or the offset is past the symbol's known size: a function's stated size, or for data the size of its CodeView type or the width its value name gives, such as 4 for `__real@3f800000`. Data with no known size leaves the destination a number. A static data label or other symbol between them leaves the destination a number, even where a function without a stated size could run past it. Any other destination, a destination inside the compared function, a 16-bit displacement and a field that has a relocation of any type are unchanged. A symbol known to be data is not read this way, even in a code section: one with a CodeView data type or a value name, or with a name a compiler gives to data, such as `$SG12`, `$S7`, `$T12`, `??_C@...`, a static guard, an EH or RTTI record or a vtable. A name that only starts with `$` or `_$`, such as the assembler label `$Worker`, is not one of these. A symbol with no function type, no debug type and an ordinary name can be code or data: untyped COFF does not say which. It is read as code, so the bytes of such data in a code section can read as a call. These references compare by name like relocated ones, propose no new names, and are no evidence for references the mapping lacks. This and any other reference to a static of your object do not count as a mapping cause when the original's reference, in the mapping or read from its bytes, is to a symbol of another module. They also take no address from a mapping symbol of that name in another module, so an original operand with no reference there is no mapping cause by address either; a symbol of the compared unit's module gives the address as before. So does a verified copy of a folded function that the unit emits, also when the module that stores the body has a symbol of the same name. When the unit's own module also has that name at another address, as a symbol, an observed alias or an allocation's export name, the reference gets no address. A folded body is a function, so a reference to data or to a section in your object never takes its address; a pointer to your function does. For a reference read from the bytes, the symbol found there is only the nearest one: when your static's address in the mapping plus the addend is the original's value, the operand is still a mapping cause, whatever module those bytes belong to. `_array+0x10`, one past the end of a 16-byte array, is such an operand. Its storage is compared with that of your static in the mapping, as for a reference in the mapping, and not with that of the symbol found there, so the next symbol can be BSS when the array is initialized data. A project with no explicit comparison units works the same way: the unit is then the module that owns the original's symbol. When no module owns it, the name alone decides. **View > Details** gives the number of operands read this way.
- **Other calls and jumps with no relocation.** An operand that stays a number under the rule above, and any jump with an 8-bit distance, compares by the place it leads to. That place is the nearest symbol at or before the destination, plus the distance from it. Each side looks for the symbol among its own: your object's in the same section, and the mapping's. The operands match when both places have the same distance and a symbol name in common, or when both are at the same distance from the compared function itself. When several symbols start there, one common name is enough. The row then shows the place, such as `As_Object+0x40`. Otherwise it shows both numbers and differs, also when the distances in the bytes are the same.
- **Calls into the same function.** A call needs no relocation to lead to its own function, such as a recursive call in assembler code or `call $+5` in front of a `pop`. When at least one side has no relocation in the mapping or in your object, the operands match when both calls lead to the same row, as with jumps. A field that the mapping rejects as a reference counts as one without a relocation, and doesn't match a relocation on the other side. The row shows the function's name, and a distance if the call doesn't lead to its start. When both sides have a relocation, they compare by name.
- **Jumps into an instruction.** Assembler code can jump to a byte inside an instruction, where no row starts. The same applies to such calls. The operands match when both sides land in the same row, at the same byte of it, and the bytes of that row are the same on both sides with no relocation in it. Otherwise the row says why they differ, because both sides can read the same.
- **Constants without a name.** Watcom gives strings and other constants no name, so your object refers to one as its section and an offset. In a project with a Watcom compiler, such an operand matches when the original has the same bytes at the address it uses. The mapping needs no relocation for it: in an original with base relocations, those show which operands are addresses. A constant counts up to the next place in your object that a reference or a symbol leads to, and a text at least up to its final zero. At most 64 KB are compared, and a constant with a relocation inside it never matches. It doesn't match either when the mapping has a symbol at that address in the original: your object would refer to a global by its name. The row then gives the name. So leave strings in the original unnamed, as Watcom does. Two constants must also be in the same order on both sides, because a program can have the same text twice. An image report checks that order across all functions of your object: functions that disagree are incomplete, and **View > Details** says which constant it is. A comparison of one symbol, or a project report, can only check the function itself, and says so. The row also says when a text is the same but the bytes after it differ. Three limits are left, where a different constant still matches:
  - When only one of two equal texts is used in your object, nothing shows which of the two the original uses.
  - The length comes from your object only. `"Maps"` matches the start of `"Maps\0*.map"` in the original, because the bytes after it can also belong to a function that you haven't written yet.
  - An address inside a named global, such as the second element of an array, can match a constant with the same contents. Only the start of a symbol counts as named.
- **An external and a static.** Another object can't refer to a static. So a reference to an external that your object doesn't define never matches a symbol that the mapping says is a static of a module, also when the names are the same. When the original has no static there, the binding in the mapping is wrong: set it to **External**. The strict score counts the difference. The code-only score doesn't when a correction of the mapping can remove it. The rule applies only when names or mapped addresses are compared. These are not affected:
  - A static that no module owns, because nothing says yet which object it is in.
  - An external that your object defines itself, and a weak external.
  - A name that a verified folded external has too. When the mapping has a static and an external with one name, the original's reference decides which one it is.
- **A static that the linker folded.** When a reference has a reviewed choice of a [fold member](mapping-records.md), the member decides, not the module that stores the body. A local member that this comparison unit defines is the unit's own static, so your object needs its own static with that name. If it refers to an external of that name instead, the row says so. An external member that this unit defines matches a static of your object, whichever module stores the body. One that this unit doesn't define doesn't match it when another module stores the body or another unit defines the member. A choice without a current verification leaves the row incomplete.
- **Which symbol a static of your object is.** A name alone doesn't say it, because every object can have its own static with that name. When the function has a module, its static is the symbol of that module. In other cases:

  | In the mapping | In your objects | Result for a reference to the static |
  |---|---|---|
  | One symbol without a module | No other object has a static with that name | Matches |
  | One symbol without a module | Another object has one too | Incomplete. At most one of them is the symbol. The row says which objects have one |
  | Several symbols without a module | Any | Incomplete |
  | A symbol of the module of this object | Any | Matches |
  | A symbol of another module | Your object is the object of a different module, or the report has the object of that module | Differs |
  | A symbol of a module | Neither of these is known | Matches, and **View > Details** says that nothing shows which static it is |

  - Give the symbol and the functions that use it their modules to settle an incomplete row. **Create module** does both when it is certain that the static is this object's: a function of the module that matches in everything else uses it, no other object leads to its address, and its own contents match. If the row of the static says that it is in several objects, define it by hand in the mapper, in the module of its object. The mapping can then have another symbol with the same name for the static of the other object. Add that one by hand too, because names lists and name proposals add a name once. Watcom's static initializers are the exception, see below. With a module for the symbol only, the functions of other objects that use their own static differ. When a row differs although the static is the right one, check the module of the symbol, the modules of the functions, and the object paths of these modules.
  - The linker keeps one copy of an inline function, and that copy uses the static of the object that it came from. So your copy matches in every object that has one, and **View > Details** says that the static can be the one of another object.
  - A static in a COMDAT, such as a static function that was compiled with `/Gy`, can be folded with an equal one of another object. In a function without a module it never differs only because the symbol has another module. **View > Details** says so, but the comparison doesn't check whether the two are equal. The row of the static itself shows that.
  - A row is incomplete for this reason only when everything else matches. **Create module** still offers its function, because everything in it was compared. The report marks the row with `unproved_static`.
  - For a symbol without a module, a copy of the same object is no other object. Neither is an object with the same static function in a COMDAT, with equal bytes and relocations to externals only. Statics that go with an inline function don't count, because the linker keeps one copy.
  - Compiler-numbered data such as `$SG12` is compared by its contents, so this doesn't apply to it when both sides have contents to compare. A call to compiler-numbered code such as `_$E7` isn't compared by contents: look at the row of that code.
  - A comparison of one symbol, a project report, and an image report that doesn't have all objects of the folder can't check the other objects. They show the match, and **View > Details** says that this wasn't checked. A package of a project with a Microsoft compiler doesn't list the symbols without a module, so a comparison with it doesn't say so.
- **Static initializers of a Watcom compiler.** Every object with static objects to construct has a static function `W?.fn_init$n()v`, and the startup code runs all of them from a list. An image report finds out which one belongs to each object:
  - The code of the object has to be the same as the original's at that address, without the bytes that the linker changes, and the startup code has to run the function. No reference may contradict the mapping: where the original uses an address that the mapping has a symbol for, your object has to use that symbol by one of its names. The same goes for an address inside a symbol whose size the mapping has, unless your object uses that part of the same symbol.
  - One of two things then shows whose it is. Either an external function that follows it in the object has an address in the mapping at exactly the same distance. Or no other initializer in the original has this code, no other object has the same, and the code uses a variable of this object where the mapping has it. In both cases, no other object that was read may define that name. A name in a COMDAT, such as an inline function, shows nothing, because every object can have a copy. A constructor or another function that the code calls shows nothing either: the initializer of every object with a static of that class calls it. The second way can be wrong in one case: the original's initializer is from an object that is missing in your folder, uses an external variable of this object with the same code, and the initializer of this object is out of date.
  - Equal code alone proves nothing, however long it is. The original can have it from an object that is missing in your folder or is out of date.
  - An initializer found in this way starts ticked as a [name proposal](diff-command.md#names-from-your-objects), and it is compared with the symbol at that address. The mapping can have many symbols with this name, and none of them needs a module for that. **Create module** then gives each to its module, without a function that has no name behind it. It leaves out an initializer whose code runs on into such a function, until you name that function.
  - Two kinds of proposals aren't ticked: the only initializer with this code when nothing else shows whose it is, and, if the code or the distance differs, the last initializer in front of the next function of the object when the mapping has no function between them. After you accept such a row, the object is compared with that function, but the result is incomplete and says why. diffzilla takes no names from it, and **Create module** leaves it out. To settle it, name the function that follows the initializer in the object, or give the initializer an allocation in the module of the object.
  - If nothing shows which one is this object's, the row has no pair and says so, also when only one object has an initializer. A comparison of one symbol can't find this out. Use the image report, or give the function its module.
- **A symbol and a distance.** Watcom can read a variable from an address in front of it, such as `mov eax, [_height-3]` and a shift for one byte, or start an array at another index. The original has only the address, so the mapping reads it from the symbol before, as `_handler+0x5`. In a project with a Watcom compiler, such an operand matches when the mapped address of your symbol plus the distance is exactly the address in the original. The row shows both readings, and **View > Details** gives the number of such operands. These rules apply:
  - The mapping has one symbol with that name. When a module owns the symbol, a static of your object has to be in the same module, and any other reference needs a symbol that is not static. When no module owns it, a static of your object matches only if no other object of the image report has a static with that name. A comparison of one symbol, or an image report that doesn't have all objects of the folder, can't check that, and **View > Details** says so.
  - The original has an accepted relocation or a base relocation at that operand, or it is a call or jump.
  - When another symbol starts exactly at the address, the original may mean that one. The operand then matches only if your symbol starts there too, or if the operand is large enough to reach the first byte of your symbol. `lea` reads nothing, so it needs the first. An operand with a register, such as `[eax+_table-4]`, reads another place than the address. It matches also when the symbol that starts there is no larger than what the operand reads, because a register can't select a part of such a variable. The mapping has to know its size, or it starts an allocation of that size. A package doesn't have these sizes, so such an operand differs there.
  - A distance forward never matches when it leads past the start of another symbol, or to a place where the mapping has no symbol. The nearest symbol in the mapping decides that, also when a stored relocation has another target and a longer distance. A stored relocation with the same symbol and distance as your operand matches by its name, whatever starts in between.
  - A distance backward has no limit. An array that starts at a high index is far in front of its symbol.
  - When the address is the right one and only another symbol stops the match, the row says so.

## Function-owned storage

**What you see.** Selecting a function with reviewed storage (legacy-v1, strict-v2 or comparison-v1) shows the complete reviewed envelope with typed data and padding. **View > Details** identifies the legacy contract, and lists index domains and indirect calls used only for comparison as unproved.

**What to do.** To compare only one internal table, selector or alias, select it by its own mapping ID.

### Rules

- **Native checks.** Applied and saved function selections with this storage rerun their native checks first. Strict-v2 and comparison-v1 also verify dependency framing.
- **Internal parts.** An internal table, selector or alias selected by its own ID compares only its declared data. The parent gets the same native proof checks first; references use the exported function-relative expressions.
- **Aliases.** Same-address aliases have their own IDs and extents.
- **Declared data.** Data with a positive size, mapped by you in executable storage, is shown as data, with a mapping-declaration label when no function-owned relation exists.
- **Unproved parts.** Live checked function-owned storage uses recorded native layout records; index domains and indirect-call targets used only for comparison are not proved.

## Reviewed data views

**What you see.** For a reviewed data view in an applied or saved mapping, **View > Details** shows the owner and byte offset. A reference to a view matches a reference to its owner at the same offset; see [References into a reviewed data view](comparison-scores.md#references-into-a-reviewed-data-view).

### Rules

- **Sizes.** Declared sizes are known. An unknown view extends provisionally to its owner's end and is unconfirmed. Same-address aliases have their own IDs.
- **Unchanged by defaults.** Comparison defaults and Undo/Redo do not change this size knowledge.
- **Partial fields.** A partial relocated field is incomplete, including a rebuilt field that starts before the selected symbol.
- **Rejected relocations.** A candidate that you rejected as a relocation is still numeric, including when a view selects part of it.
- **Labels only.** These labels describe the stored mapping relation and do not prove anything else about the image.

## Rebuilt data extents

**What you see.** Rebuilt data can have a size from its own records, such as a value-named scalar, a unique data COMDAT or a CodeView type. Extra inferred tails are still shown. To compare the declared record or the whole allocation, see [Compare the record or the whole allocation](../manual/compare-data.md#compare-the-record-or-the-whole-allocation).

### Rules

- **Own extents.** Rebuilt value-named scalars can set their own checked extent, and a unique data COMDAT can set its allocation bounds.
- **`__real@` names.** A `__real@` name whose bytes disagree is an input problem even when relocation names match. A VC6 name such as `__real@4@3ff583126e978d4fe000` can give more bits than the stored value has: VC6 folds float constants in double and spells the name from the result before it rounds the result to float. Such a name agrees with bytes that are its value rounded to the stored width, to nearest with ties to even. The row stays complete and gets the note "Legacy __real@ name gives a wider value; the stored 4 bytes are that value rounded". A name that rounds to infinity, has no integer bit, or gives a subnormal value with bits below the stored width is refused. Infinity and NaN names are read exactly, such as LIBCMT's `__real@8@7fff8000000000000000`.
- **Named floats.** The comparison uses the names the user gave floats and doubles.
- **Conflicts.** Known symbolic-field conflicts are errors.
- **Record bounds.** A rebuilt COMDAT can have a logical object extent from CodeView that is smaller than its allocation. For mapping and single-symbol package comparisons, **Use record bounds** uses that extent on the rebuilt side, and the original extent is decided on its own. **Full allocation** restores the allocation comparison. The scope notice reports unclassified tails separately; those bytes are included and are not assumed to be padding. A matching object score cannot confirm an uncertain original extent.
- **Types.** Type information can refine an inferred rebuilt data extent and supply member labels. It does not prove original ownership or mark original bytes as padding. A PDB layout is an interpretation of the rebuilt declaration; labels on original bytes are hypotheses.

## RTTI record and allocation scopes

**What you see.** For supported VC5/VC6 RTTI names, the Symbol page offers **Use record bounds** and **Full allocation**. The choice applies to the page and is not a project default.

### Rules

- **Automatic scope** compares the confirmed original record against rebuilt bounds read from the object itself. The original compiler profile never supplies a rebuilt layout.
- **Use record bounds** uses a supported record boundary when available. **Full allocation** includes every data byte read, without inferring data padding.
- **Aggregate reports.** Saved-project aggregate reports measure the record and its unclassified allocation context separately. The context contributes physical data bytes but is neither another logical symbol nor padding. So a 16-byte exact record inside a 32-byte input can count as one matched logical symbol while total coverage is 50 percent and `extent-unconfirmed`. Masks never resolve that.
- **Rebuilt-only ranges** use real COFF coordinates, and the original profile never trims rebuilt bounds.
- **Package and image reports.** Package reports can also split rebuilt CodeView objects that are declared on their own from their allocations. Image mode also reports logical and allocation measurements and original-tail overview coverage.

CLI options are in [Padding and data scope](diff-command.md#padding-and-data-scope).

## The repeated-base flag in RTTI records

**What you see.** A class hierarchy descriptor (`??_R3`) reads as exact although `attributes` is 1 on one side and 5 on the other. If the rest of the row is equal, it has the mark `F`. Its tooltip and the details say why.

Value 4 of `attributes` marks a class that has the same base class more than once. VC6 sets it or leaves it out regardless of the class. Identical compiles give the same result, but an unrelated change to the source can flip it. What decides it is unknown, so there is no known way to fix the difference in your source.

### Rules

- **Ignored** when nothing else in `attributes` differs and both classes have a base class more than once. The rest of the record, its size and its relocations are compared as usual.
- **Virtual bases.** A virtual base that several bases share is in the list more than once, but the class has only one of it, and VC6 never sets value 4 for it. So an entry only counts as repeated when its descriptor also has value 2, for an ambiguous base. A base that is there both as a virtual and as an ordinary one is repeated.
- **How the base classes are found.** From the base class array (`??_R2`) and the type of each base class descriptor (`??_R1`): in the original executable, and in your object through its relocations. In a linked comparison your side is read from your executable.
- **Otherwise it counts,** and the row says why: a side has no base class more than once, or its base classes can't be read.
- **Compiler.** The rule applies to VC6. VC5 (11.00.7022) also leaves the value out for such classes, but the rule doesn't cover it. Your object has to show VC6 in its `@comp.id` symbol. For the original, the project's compiler setting decides. Without that setting, the Rich header of the original has to list more objects from VC6's C++ compiler than from any other C or C++ compiler. VC6's C compiler, assemblers, imports and tools don't matter. This shows how most of the program was built, not which compiler made this record: a program from another compiler can have a few VC6 objects from a library. If the evidence is wrong for your program, [set the compiler](cli-project.md#set-compiler).
- **Packages.** A package doesn't have the original's base classes. The flag counts unless you also give the original with `--image`.
- **Masks.** A saved mask on the flag still works, but is no longer needed when the flag is ignored.

Report fields: [`repeated_base_flag_ignored`](diff-reports.md#ignored-flags-in-rtti-records).

## Verified folded occurrences

**What you see.** The Project and Object pages score folded code too: an object's definition of a folded declaration compares with the group's body, and its row's `pairing_rule` is `fold-emission`. **View > Details** shows emission and unit IDs.

**What to do.** Use the fold editor for declaration and role changes; rename, restore and change-target actions on the physical symbol are off for logical occurrences. A comparison that reads **may change: comparison unfinished** is missing a choice or a current proof.

### Rules

- **Selector.** The target selector also accepts a stable fold-emission ID. The workbench resolves its logical declaration and comparison unit separately from the physical source symbol.
- **Pairs.** A saved pair is scoped by logical member and unit, so copies of one declaration in different units do not become different declarations.
- **Supported subset.** It needs an enabled emission, a verified declaration and a current valid source proof. Missing, disabled or stale source proofs refuse the selection.
- **References.** Accepted references follow reviewed member choices, with emission-specific choices overriding member defaults. Recursive calls use their logical target; internal branches that are not calls follow the copied section.
- **Dependencies.** Ordinary dependencies use the selected unit's owned layout, so a dependency can be defined in one unit and external in another. References from ordinary physical callers and data slots use reviewed canonical choices in that unit.
- **Unfinished.** Missing choices, stale target proofs and unavailable local definitions make the comparison **may change: comparison unfinished**.
- **Still available.** Applied-source comparison defaults and saved pairs are available.
- **Refresh.** Automatic refresh is pinned to the occurrence, and does not go back to its physical body.
- **Physical previews.** Live physical previews that intersect folds are incomplete; select a verified emitted occurrence for unfolded routing.

## Weak references

**What you see.** A weak external operand shows its fallback name and search mode in the assembly. When your object has a COFF weak field opposite a mapped field, the row offers **Mark relocation as weak…**. The **Mapping** menu has **Stored weak decisions…**, **Weak declarations in this object…** and **Review weak declaration…**.

**What to do.** Record a weak reference with **Mark relocation as weak…**, or record that a relocation is not weak with **Mark relocation as not weak…**. Remove stored decisions from **Stored weak decisions…**. None of these resolve the final link destination.

### Rules: how weak operands compare

- **Contract.** A change to the fallback or search contract is a strict and code-only difference even if the primary name matches.
- **Storage.** Storage and the optional **Relax externals** also apply to fallback storage. The relocation type check covers the relocation record only; fallback symbol types are for inspection.
- **No resolution.** diffzilla does not resolve a weak primary by finding a mapped symbol with the same name. Unsupported fallback chains are incomplete. Equal unit objects do not prove a whole-program link.
- **Defaults.** If a field in the original points to a weak reference's default, it compares as the same reference, because it contains the value from the original link. For example, an original vtable slot can point to `??_G...` while the rebuilt slot refers to a weak `??_E...` that defaults to it. A reviewed ordinary reference decision leaves the difference visible. Whether the rebuilt link would define the primary instead is not checked.
- **Projections.** Live and saved-snapshot sources apply stored reviewed projections for the matching unit and source occurrence. **Change relocation target…** is off for projected fields.
- **Library aliases.** This is the one case where diffzilla resolves a name the way the link does. A weak declaration in a module that owns no contributions is a [library alias](mapping-records.md#library-aliases), such as `_open -> __open` from `OLDNAMES.LIB`. A plain undefined external `_open` in your object compares as `__open` when nothing in the mapping, no verified fold member and (in image mode) no rebuilt object defines `_open`. The row shows `{alias of __open}`, and the result has a note on your side. The reference gets no weak contract: it is an ordinary reference that the link sends to the default. The [rules](diff-command.md#library-aliases) are in the diff command reference. On the original side, a relocation that [records a library alias](mapping-records.md#alias-of-a-relocation) shows the alias in the same way. This text does not change the score.

### Mark relocation as weak

**Mark relocation as weak…** appears for an accepted mapped field opposite a COFF weak field in the object. The steps are in [Mark a relocation as weak](../manual/compare-fixing.md#mark-a-relocation-as-weak).

- **Dialog fields.** **Mapped field**, **Weak field in your object**, **Mapped fallback ID** (a mapped symbol or member ID; blank uses the current weak fallback) and **Scope**. For a copied function, **Scope** is **This emitted occurrence** or **Default for this copy in the object**. Otherwise it is fixed at **Shared field in this object**.
- **Review.** **Prepare review** fills **Review summary** and **Contextual effects** with the unit, source scope, raw weak and fallback names, search mode, signed addend, object hash and any shared-declaration or proof effects. **Apply to mapping** is off until a prepared review changes something.
- **What it records.** The action saves the canonical reference and adds or updates its scoped weak expression. It does not resolve the final link destination.
- **Review inputs.** The review runs in the background against the applied draft, using the class-105 primary read from the object, its auxiliary fallback and search fields, and the relocated word. Source records give the object hash and byte positions of the weak primary and relocation field.
- **Apply** is one Undo group and can replace an ordinary decision for that scope. A change to a shared declaration must also satisfy the existing projected addends.
- **Scope.** The dialog changes one field per repair, and supports versions 1 and 2 of applied drafts. Saved snapshots and packages are read-only. See [weak record scopes](mapping-records.md#weak-external-storage-feature).
- **Inherited defaults.** An inherited ordinary member default is still stored when you repair only its emission. Inspect the **Contextual effects** tab for inherited, future, disabled and unchanged contexts.

### Mark relocation as not weak

**Mark relocation as not weak…** records that a relocation is not weak, so no weak decision applies to it. It is available for an accepted field in the applied diff row, including copied functions, and from **Stored weak decisions…** for a selected projection or ordinary record without an object or function.

The steps are in [Mark a relocation as not weak](../manual/compare-fixing.md#mark-a-relocation-as-not-weak).

- **Scopes.** The mapping field, the default for a copy (member-default scope), or one copy (occurrence scope), including disabled occurrences.
- **Review.** **Prepare review** fills the **Review summary**, **Contextual effects** and **Verification changes** tabs. **Apply to mapping** applies the prepared review.
- **Unchanged.** The relocation's target and addend do not change. The review checks the original field's bytes and target arithmetic. It records mapping intent, not proof of the original compiler's expression.
- **Projections.** Replacing a weak projection leaves its declaration and Source records stored; an unused weak declaration still contributes its COFF primary. Removing that declaration needs a separate review.
- **Overrides.** An ordinary override that you enter saves canonical and folded intent and stops weak inheritance.
- **Discarded reviews.** Changing scope or the case-sensitive filter discards a prepared review. Filtering the scope picker does not change the IDs. An ordinary decision that is already stored in the same form is a no-op, with Apply off.
- **Apply** is one Undo group, and nothing is written until you save. Saved and package sources have the action off. An ordinary decision does not set a final linked target.

### Stored weak decisions

With **Applied mapping** selected, open **Stored weak decisions…** (in the **Mapping** menu on the Symbol or Object page) for the object shown in **Options…**. No function selection or rebuilt object is needed. You can browse without an image; a removal review needs the verified original image attached. The steps are in [Remove a stored weak decision](../manual/compare-fixing.md#remove-a-stored-weak-decision).

- **Table.** The table lists declarations, scoped weak projections and ordinary overrides. The filter is case-sensitive and searches the raw name, record ID, reference, source and unit.
- **Review.** **Prepare removal review** reviews the one selected record and fills the **Effective decisions**, **Removed records**, **Verification changes** and **Review summary** tabs. **Apply removal to mapping** applies it.
- **Dependent projections.** Removing a declaration with dependent projections needs **Also remove dependent stored projections**. Removing a projection leaves its declaration, even an unused one. Declaration cascades leave ordinary overrides that do not depend on them.
- **Revealed defaults.** Removing an emission override can reveal a member default. Removing a member default affects future occurrences and can leave existing emission overrides unchanged. Removing an ordinary override can reveal a weak default; removing a weak occurrence can reveal an ordinary default. The review lists these effects, including disabled occurrences, and identifies the inherited record, as distinct from absence.
- **Apply** is one Undo group. Canonical reference targets, addends, observations and folded choices do not change. Source provenance and the feature gate are still stored. Nothing is written until you save.
- **Invalidation.** Mapping edits, project, source or object changes, focus loss and build-state changes invalidate the review. Saved snapshots and packages have no removal controls. The action does not resolve a final link.
- **Versions.** Applied-draft removal supports version 1 and version 2 weak and ordinary decisions.

### Object weak declarations

Choose an object ID or name in **Options…** and open **Weak declarations in this object…** (in the **Mapping** menu on the Symbol or Object page). The **Object weak declarations** dialog lists every weak declaration in the object, including unused ones.

- **Selection.** A function selection is optional. A module with no comparison units that you declared can use its automatic module context; select an object when the project declares comparison units. Applied mapping, Saved mapping and export-package targets use their own source identities.
- **Table.** The table pairs raw primary names that are the same and shows both fallback and search contracts. **Show equal** includes matching rows. The filter searches raw primary and fallback names case-sensitively. Duplicate names are ambiguous.
- **Details.** The detail pane lists declaration IDs, raw COFF slots, binding and domain facts, the name bytes and diagnostics.
- **Policy controls.** Storage and **Relax externals** are separate policy controls; changing them reuses the facts already read.
- **Counts** describe resolver declarations, separately from byte scores. Unsupported fallback proofs and missing inputs are incomplete or unavailable. Validating recorded native fallbacks needs the original image; package mode inspects the object metadata read. Link resolution needs more link inputs.
- **Invalidation.** Mapping edits, source or unit changes, input reloads and builds invalidate the view. **Refresh inputs** reads the current mapping and cached object. Press F5 on the Symbol page to read a changed object, then refresh the dialog. Reading still waits for application focus and builds.
- **Editing.** Saved and package sources have mapping edits off. Applied mapping can open a declaration review from this list. The other mapping and weak-reference actions are in their own editors.

**Mapping > Review weak declaration…** (beside **Weak declarations in this object…**) creates an unused declaration or updates an existing one without selecting a function. The applied draft needs its verified original image and an object read. In the **Object weak declarations** dialog, **Review declaration…** uses the selected declaration ID and raw primary slot when each side is unambiguous. The steps are in [Create or update a weak declaration](../manual/compare-fixing.md#create-or-update-a-weak-declaration).

- **Mapping action.** **Create a new declaration**, or **Update NAME [ID]** for a declaration the mapping already has.
- **Mapped fallback ID.** Suggestions use raw fallback names that are the same. They do not resolve duplicate identities or decide a link result.
- **Prepare review** checks the record read from the object, all dependent original fields, folded choices and proof dependencies, and fills **Summary**, **Contextual effects**, **Original fields** and **Verification changes**.
- **Apply mapping edit** is off for a review that changes nothing. Input changes clear the review. Apply is one Undo group, and nothing is written until you save.
- **Unused declarations.** An unused declaration still emits a weak primary.

### Weak data in packages

- **Profile 9.** A profile-9 package contains reviewed weak declarations, fallback and search contracts and per-source projected references. The Symbol page shows those contracts and compares them with the rebuilt object. It does not infer a link result or give the weak primary its fallback's address.
- **Version 2.** Packages with weak metadata version 2 also contain ordinary decisions that were entered by hand. The instruction and data view shows the effective ordinary target, and unused weak declarations are in the separate unit inventory.
- **Verification.** Package views turn off all mapping repairs. Use the separate export verifier with the saved mapping and original image to check that package claims reproduce that mapping.

### `__real@` fallbacks

Native export also checks unused `__real@` fallbacks. Their bits must match the name and fit initialized data; BSS and overlapping accepted symbolic fields do not prove a literal value. User-named floats and doubles have ordinary symbol behaviour. A value-named weak primary still needs link-context proof. Literal-value checks follow the selected unit and its dependencies. Use **Weak declarations in this object…** to inspect unused records.

## Grouped sections

**What you see.** A rebuilt object can place a definition in a grouped section such as `.CRT$XCU`, while the original image shows only the merged `.CRT`. When either side gives a `$` group and the names differ, the comparison says so:

```text
Grouped section differs: mapping emits .CRT, rebuilt uses .CRT$XCU
```

**What to do.** Add the name with a [`grouped-section`](edit-requests.md#grouped-section-names) edit; export then emits it and the difference goes away.

### Rules

- **No grouped names yet.** If the mapping has no grouped names, the message is an annotation suggesting the fix, and scores do not change.
- **Grouped names declared.** Once a mapping declares grouped names, a differing group is a placement difference, which fails thresholds like other placement differences.

## Replicated constants

**What you see.** **View > Details** can identify same-named local data copies in different modules with equal initial bytes and confirmed sizes. If the rebuilt object refers to one external definition, it highlights that mismatch. Select the referring row to see the suggestion and the member IDs, modules and RVAs.

**What to do.** Review initializers, destructors, CRT slots, interior references and the home module before adopting a shared definition. On the Symbol page, choose **Mapping > Review replicated group…** to review a group and adopt or withdraw its policy. See [replicated-definition records](mapping-records.md#replicated-definition-storage-feature).

### Rules

- **Suggestions only.** Names, bytes, references, scores and exports do not change. A missing rebuilt data definition is still missing and still affects coverage.
- **Identity.** Compiler-numbered names do not prove cross-module identity. Value-named constants must match their encoded bits.
- **Reports.** Saved-project JSON has `replica_discovery` with members, triggers, limits and completeness. Packages do not inherit discovery suggestions.
- **Export.** Current native policy reviews, stored on their own, can export supported data-only Single groups or Per-unit policies in the [replica package profile](export-package-features.md#replicated-definitions). The export-package source of the Symbol page can read those outputs, and **View > Details** shows original and projected routing.
- **Single policy.** Saved-project diffs and reports apply an adopted Single policy the way export does. The home copy is compared under the group's linkage name, and references to any copy or placed alias are compared as references to that home output, with their addends. So a rebuilt `fld [?ONE_RAD@@3MB]` matches the original read of a unit's own private copy. Omitted copies are not definitions of their units: reports leave them out, and selecting one shows its home definition instead. An exception is an object that still has its own static with the linkage name, although the group's home is in another unit. Image and project reports then compare that group in this unit as recorded, by the names of its copies, and the row of the copy says so. In an image report, the row of your object's static says so if the copy in the mapping has another name. A comparison of one symbol doesn't make this exception, so it can match where the reports show a different name, and it doesn't compare the contents of the static.
- **Per-unit policy.** A Per-unit policy compares each copy in its own unit.
- **Refusals.** Unreviewed or stale policies refuse with `replicated-diff-unavailable`. The review window gives the reason for a stale policy. A policy recorded by 0.4.1 or earlier that still matches its review can have its fingerprints rewritten with **Refresh fingerprints**, so that a later rename does not make it stale. The refresh is one undoable edit and moves no rows. After a real change makes saved choices stale, **Re-adopt stale choices** previews and then re-adopts every one whose review passes again, each after the groups it reads, as one undoable edit.

## Compiler-generated name hints

**What you see.** **View > Details** identifies supported raw MSVC-style spellings for literals, helpers, statics, EH records, RTTI and vtables, with the names read, owners, extents and comparison criteria.

### Rules

- **Conventions.** The saved project's compiler profile supplies the older numeric conventions. Package mode shows generic spelling hints and leaves ambiguous helpers that depend on the profile unclassified.
- **Roles.** Numbered helpers can have an unresolved role; named float and double constants use their source names.
- **Information only.** RTTI record-size hints are informational, and vtable names give no slot count.
- **Reports.** JSON gives `generated_name_hints` separately on each side, with its name-pattern basis and limits.

[Comparing objects and symbols](../manual/compare-objects.md) · [Comparison workspace reference](comparison-workspace.md) · [Documentation index](../index.md)
