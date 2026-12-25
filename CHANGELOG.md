# Changelog

## Unreleased

- `[toolchain] compiler` in `project.toml` also accepts `watcom10.5` and `watcom10.6`, together with the line `toolchain_version = 2`, which makes older builds refuse the project. In such a project, diffzilla does not read names by Microsoft's rules: `literal-names`, `generated-roles`, `record-sizes` and **Build types…** refuse with a reason, and a scan does not take `fs:[0]` for `__except_list`. Projects of other compilers are saved as before.
- Objects from the Watcom 10.x C and C++ compilers can be compared. The OMF reader now also reads COMDATs, relative calls, local names, weak and lazy externals, communal data and line numbers, so the source line column works for OMF objects too. Debug segments no longer stop an object from being read. A 16-bit module is refused with a message that says so.
- A data row in which a weak reference matches the original through its default now says why, `first {weak -> __purecall}`. Before, the two sides showed different names and were marked equal. **Line up equal bytes** follows the same rule, so one extra vtable slot no longer marks the slots after it that match through their default.
- In a project with a Watcom compiler, a function can have a lead: the jump tables that Watcom puts directly in front of the function. The lead needs no size and no module. The tables then belong to that function, not to the end of the function before it, and code analysis, coverage and comparisons follow their slots.
- In a project with a Watcom compiler, a jump table in front of a function in your object belongs to that function too, and its slots are compared one by one: the count, the order and each destination. diffzilla first proves which function uses the table. If it can't, the comparison is incomplete and says why. Saved results are compared again once after the update.
- `symbol-leads` and names-list imports find the jump tables in front of functions in the original and record them, in a project with a Watcom compiler. Stored relocations to a table move to the function that has it in the same change. A comparison of a function whose tables are not recorded yet is incomplete and says so. `scan` records jumps into the middle of another function in such a project. A names list skips names that are on such a table.
- In a project with a Watcom compiler, a `switch` that searches a list of values before it jumps (`repne scas`) can be compared. The list belongs to the function together with its jump table, and its values are compared one by one. `symbol-leads` and names-list imports record it, and **Create module** gives it to the module.
- An export package of a project with a Watcom compiler says which compiler that is, and comparisons with the package follow its rules. It also lists the names of all symbols and where the mapping has them, so a name that two symbols have, or a constant at a symbol's address, gives the same result as in the project. Functions with jump tables in front of them can be exported, also when a table leads into the shared end of another function. An address in such a table that has no accepted relocation blocks the module, and the export says which one. Older builds refuse these packages. Packages of other projects are the same as before.
- In a project with a Watcom compiler, **Create module** gives a new module the jump tables in front of its functions, if `symbol-leads` or a names list has recorded them, and moving a function to another module moves its tables too. `sweep` stops at a jump table, and `locate` ranks candidates by the code after their tables.
- In a project with a names list only, an import jump (`jmp` through an import address) after a function is no longer read as part of that function.
- In a project with a Watcom compiler, `scan` no longer records a number that looks like an address, such as 5000000, as a relocation, if the original has base relocations and none for that operand. The notes give the total.
- Gaps that a Watcom compiler or linker fills no longer stop a check of folded functions.
- Jumps and calls without a relocation now match when both sides lead to the same distance from the same symbol, also with an 8-bit distance or when several symbols start at one address. A jump into the middle of an instruction matches when both sides land on the same byte of an equal row. Before, these showed two numbers and differed.
- A call to a static that the linker folded with functions of other modules matches the static in your object, if the reference has a reviewed choice of that fold member and its unit defines it. Before, it differed although both sides showed the same name, because the comparison used the module that stores the folded body. An external member that only other units define doesn't match a static in your object, and where the original uses its own static but your object an external of that name, the row says that your object needs its own static.
- A call without a relocation that leads into its own function, such as a recursive call in assembler code, now matches when both sides lead to the same row. The row shows the function's name. Before, it showed two numbers and differed, although the bytes were equal.
- In a project with a Watcom compiler, the instructions that fill the end of a function are left out of its score, and coverage, the layout check and the listing show them as fill. When a names list gives no size, code analysis decides where a function ends only if fill follows. Otherwise the comparison uses your object's size.
- In a project with a Watcom compiler, a function at 100% without a recorded size now counts as exact when the original shows its size: its code ends where yours does, only fill follows, and another function comes next. Another function has to call it or point to it, or it has to be in Watcom's list of functions to run at the start or the end, or match one of yours. It needs no name in the mapping if the original leads to it. A function whose size is still unknown reads **bytes match (size unknown)**, and its tooltip says why and what to do in the mapping. The report counts these sizes in `sizes_settled_by_original_code`. Saved results are compared again once after the update.
- `symbol-leads --apply` says what is missing when the plan has no `selected` rows, instead of showing a JSON error.
- A row whose size the layout settled no longer says **Bytes match (size unknown)** as its difference.
- In a project with a Watcom compiler, strings and other constants without a name are compared by their contents, not by their offset in your object. Constants with equal contents also have to be in the same order on both sides. An image report checks this for all functions of an object together, and a project report gives the number of symbols for which it wasn't checked. A constant doesn't match an address that the mapping has a symbol for. The mapping needs no relocation for a constant, because the original's base relocations show the address.
- In a project with a Watcom compiler, an operand such as `[_height-3]` matches when the mapped address of `_height` leads to the same place in the original, also when the mapping reads that place from another symbol. The same applies to two functions with one address. An array that starts at another index, such as `[eax+_table-4]`, also matches when a variable in front of it is no larger than what the operand reads. When another symbol starts there otherwise, the row says why it doesn't match. A static that no module owns doesn't match this way when two of your objects have a static with its name.
- In a project with a Watcom compiler, the static initializer `W?.fn_init$n()v` of each object can be named, compared and given to its module, although all of them have the same name. Name proposals and image reports find out which one belongs to which object from the original's startup list, the code, and the function that follows or an external variable that only the object defines. Where the place isn't certain, the proposal isn't ticked and the comparison is incomplete. Before, a names list could add only one of them.
- Linker maps from Watcom's WLINK 10.x can be used for linked comparison and to draft an objects list. Link with `option map`, `option mangledname` and `option statics`.
- **File > Import names list…** and `diffzilla names-list --file` can read the names in the original itself when Watcom's linker left debug information in it. Choose the executable in place of a CSV file. The linker's mark for statics gives them their binding.
- OMF libraries, such as Watcom's `clib3r.lib`, are accepted wherever a `.lib` file is: choosing an object in a library, `--archive-member`, objects lists, library records, `library_paths`, `import-names` and `link-aliases`. A module that can't be read, such as one with 48-bit pointers, is refused by name and leaves the others usable. Folders in `library_paths` now also give the OMF libraries in them, which were skipped before; modules in them that can't be read are one note for each library and not a problem. `import-names` reads the import definitions of libraries such as `nt.lib`, by name and by ordinal.
- `link-aliases` finds functions and data that an OMF library gives two names, such as `free_` and `_nfree_` in Watcom's `clib3r.lib`, and records the name that the mapping doesn't have as an alias of the other one. It first checks that the original has the library's bytes there. Fill at the end of the code, and data that is all zeros, don't count.
- Clearer reasons: `--name-proposals` no longer tells you to rebuild an object when its code differs in more than names, or when it comes from a library. `move-symbol-owner` says which path to give when it doesn't find the object. In a project with a Watcom compiler, a comparison says when the function that the original calls has no name in the mapping, instead of only showing the nearest name with a distance.
- In a project with a Watcom compiler, `--locate` and the **Pair with** dialog find where a function starts when it follows the linker's zeros, or a function that ends in a jump.
- An image comparison says on a row without a pair when the mapping has a symbol with the same name, but one of the two is a static and the other is external. Before, only a comparison of one symbol said so. To pair them, change the binding of the symbol, for example with the `binding` column of a names list, or save a pair.
- `scan` now also gives a target to relocations that **Create module** stored without one, when a symbol was added at the destination later, or got a size that reaches it. Before, only relocations found by an earlier scan got one. `scan --all` reads the code of all modules in one run. It leaves out code that it can't analyse to the end, or whose relocations would put a stored proof out of date, says which, and exits with 3.
- `create-module --apply`, `move-symbol-owner`, `record-sizes`, `scan`, the same actions of the service and the window, and edits in the window such as deleting an allocation or defining a function work in a project with a claim in a section that they change. Before, they failed with "An edit affecting claims requires the verified original image". `rebind` and `convert-relocations` take `--image EXE` for this.
- **Create module** stores no target for code that refers to an address after the start of another module's static. Before, it used the static as the target, and `check` reported an error.
- A library alias in a project no longer makes the comparison of a function incomplete when one of its relocations has no target ("Copied reference has no original target anchor") or leads to a static outside its module. Such a function compares as it does without the alias.
- In a project with a Watcom compiler, **Create module** and `create-module` also propose allocations for strings and other constants without a name. A module needs them before it can be exported. A range is ticked when the module's own code or data leads to it in the original and the bytes are the same as in your object. A range that rests on equal bytes only, differs, or has something else that speaks against it is listed unticked with its reason. For a module that exists, the same command adds the ranges that are missing. `scan` gives a reference to the end of a range a target only in the module of that range, because behind it the next constant can start.
- `link-aliases` no longer fails with "duplicate object path" when two members of a library have the same name. The first one gives its aliases, and the row of the other one says why it can't.
- `import-names` tells apart DLL names that differ only in case, such as `USER32.DLL` and `USER32.dll`, when an executable imports from both. Before, a library also renamed the imports that came from the other one.
- `import-names` reads the import libraries of Watcom 10.5. Before, no import matched them.
- `create-module --apply` and `move-symbol-owner --apply` work when an object, or a library that `library_paths` lists by its own path, can't be read. They leave it out and say so. Variables, statics and constants then start unticked, because the file can have them too. Before, they failed with "The last comparison is no longer available", also after a new preview.
- `--name-proposals` no longer ticks a row that would rename a symbol, because `names-list` skips it without `--rename-ticked`. To rename, set `ticked` to 1 and use that option.
- `diff --symbol NAME --rebuilt-object OBJ` compares the symbol of that object's module when several modules have one of that name, such as a static. Before, it failed with "Ambiguous mapped linkage name".
- `import-names` refuses a library that gives an import a blank name, or a name with control characters or invalid UTF-8. Before, it stored that name.
- A jump into the middle of an instruction that has an address in it, or into data, differs although both sides read the same. The row now says why.
- An original without names can be named from your objects. With `--locate`, `diff --mode image --name-proposals` also lists the functions that have no pair, found by their code. A row is ticked only when the code is in one place, nothing speaks against it, and something confirms it, such as the functions around it or everything that it refers to. The `reason` column says what confirmed a row, or what is missing and which functions of the same object are nearest. The **Apply names** window has a filter, sorts by column, and can tick the selected rows together. This also works with objects of another version of the program. In the comparison workspace, **Apply names in the mapping…** lists them when **Find similar code for functions with no pair** is ticked. A new guide, [Naming an original without names](docs/manual/map-without-names.md), has the steps.
- Name proposals also give statics as statics, the size of a variable that the mapping has without one, and other names that an object has for the same place. A name that your objects show at two addresses is no longer ticked.
- Names lists can have the columns `binding` (`external` or `local`) and `second_name_of`. The first adds a static, or changes the binding of a symbol that no module owns. The second adds another name to an address that has one. Lists without these columns are read as before. Older builds refuse a proposals file with statics or second names. The JSON of `names-list` has version 4.
- The service's `diff.name_proposals` takes `locate`, and its rows have `binding`, `size`, `second_name_of` and `source`.
- A relocation to a static that no module owns yet is no longer an error when only one module refers to it, and the module can be exported. The static is an undefined external symbol in the exported object until **Create module** gives it a module, and the export says so.
- Applying a names list no longer fails with "duplicate stable ID" or "invalid unordered_map key" when it moves many relocations to the new names.
- In a project with a Watcom compiler, **Create module** can run again after each import of names. A function that is only the shared end of the one before it gets into that function's allocation when its name comes later.
- **Create module** leaves an object alone when it has a symbol whose name is not UTF-8, and says which one. Before, `create-module --all --preview` stopped with a JSON error.
- The GUI shows readable forms of Watcom C++ names, such as `List<Unit>::Add` for `W?Add$:List$::1n$Unit$$n(rnx$2$)v`, wherever it does so for Microsoft names, and searches find them. In a project with a Watcom compiler, C names such as `main_` and `_count` show without the added underscore. A name that Watcom cut off, or one that can't be read completely, shows as it is.
- When an original name and a new name read the same but are different, such as `_Open@8` and `@Open@8`, the comparison header, the pair list and the rename messages show both linkage names. Before, a rename could read "Renames Open to Open".
- Executables linked by Watcom's linker (WLINK) can now be opened as the original or the rebuilt file. Before, they failed with "overlapping section file backing or headers", because WLINK leaves every section's virtual size at 0 and gives `.bss` no place in the file.
- **Build commands** can add the variables of Watcom C/C++ 10.5 and 10.6 from the install folder, like those of Visual C++. `[build.environment]` and `diffzilla toolchain-env` accept `watcom10.5` and `watcom10.6`.
- The **Issues** tab and the first error of a failed build now read the messages of Watcom's compilers, `wlink`, `wlib` and `wmake`, and of Turbo Assembler, with the file and line. Before, they were only in **Output**.
- `diffzilla set-compiler` sets the compiler of a project, with preview and undo. Before, `project.toml` had to be edited by hand.
- An export can include OMF objects as your objects to compare with. Before, it refused a folder with an object from Watcom or Turbo Assembler.
- A new guide, [Working on a Watcom program](docs/manual/build-watcom.md), goes from the original executable to a first function that matches, and lists what Watcom's linker does with exported objects.
- A reference to an external that your object doesn't define no longer matches a static that a module owns in the mapping, because the linker could not connect the two. This applies to all compilers and can lower a strict score. If the symbol is not a static in the original, set its binding to **External**. If it is one, your object needs its own.
- A static of your object matches a symbol of the mapping by name only when nothing speaks against it. Before, these could all show 100%. This applies to all compilers, and saved results are compared again once after the update.
  - No module owns the symbol, and another of your objects has a different static with that name: functions and data that refer to it are now **incomplete** in an image report, and the row says which objects have one.
  - The mapping has several symbols with that name and without a module: also **incomplete**, in every comparison.
  - A module owns the symbol, and your object is certainly not that module's: a function without a module now differs in an image report. The row says what to check. Inline functions and statics that the linker can fold still match, with a note in **View > Details**.

  Give the symbol and the functions that use it their modules to settle it. **Create module** still offers these functions, and offers the static with them when only functions of that object lead to it and its contents match. A comparison of one symbol, a project report and an image report without all objects can't check your other objects, and **View > Details** says so. A comparison with a package can't check it either.
- A failed or cancelled build no longer closes the open function when the build deleted its object. The page goes on showing the last diff at the same row, and the banner says that the diff is from before the build. The next good build updates the diff in place.
- The same applies when an object is deleted without a build, is still being written, or cannot be read. The Project page, the Object page and the tree go on showing the object's last scores, marked out of date.
- While an object is missing, the project totals follow every other object and include the missing one's last scores. **F5** removes a missing object, except the one whose diff is open and those the last failed build deleted. **Closest to done** includes the last scores too, and undoing the deletion of a symbol brings its last score back, also when another object defines the symbol.
- An object that is rewritten several times in quick succession no longer crashes diffzilla or leaves the page on an old comparison.
- **Build when a source file changes** no longer turns itself off after a new comparison of the open object. It no longer starts a build for a file that was written again with the same content. It builds every change made during or just after a build, also in a header that the build was the first to include, and waits longer between builds when files change during several builds in a row.
- An open object that is rewritten several times while another application is in front is compared each time, and the banner no longer gets stuck at **Comparing the whole object**.
- When a good build moves the open function to another object, the banner offers to open it there.
- A failed build of the open object is reported in one banner with the first error. The **build failed** chip is gone.
- The list of symbols to pair with now opens only when your object was read whole and does not have the function.
- Rebuilding a library no longer closes the open function of that library.
- The message that an object is gone disappears when the object is back.
- An RTTI class hierarchy descriptor (`??_R3`) from VC6 now counts as exact when only the flag for a repeated base class differs and the class has a repeated base class on both sides. It is a flag that VC6 sets or leaves out regardless of the class. The row has the mark `F` if the rest of it is equal, and reports give the number of these records. If a side can't be checked, the flag still counts and the row says why.

## 0.4.4

Projects from earlier versions open as before. A project that uses COMMON allocations, relocation aliases, a module for an absolute symbol, or more than 64 indirect calls in one storage record needs 0.4.4 or newer; earlier versions refuse to open it. Saved Project page results are compared again once after the update.

### Building

- Build commands are now one line each, set in one **Build commands** window with a live preview. **F7** builds the open object and **Ctrl+F7** builds everything. A command shared through the project asks once before its first run.
- New placeholders: `{object_rel}`, `{source_rel}` and `{source_noext}`. The build timeout is now saved.
- When a build fails, the **Symbol** page shows the first error above the diff, with buttons to open the source line and copy the log.
- The compile database import, frozen environments and setup-script capture are gone from the build panel. Earlier build commands are offered in the new window; nothing changes on disk until you save.
- **Build > Open source file** (**Ctrl+E**) opens the open object's source file.

### Symbol and Object pages

- After a rebuild, the open function's new diff shows within a fraction of a second. The object and then the project are compared after it, and a banner says when a result is provisional.
- Stepping through functions no longer shows an empty page, and a refresh no longer scrolls the lists or the diff.
- **Pair with…** shows the unpaired symbols of the other side in place of the diff, best match first. **Pair and rename original** (Alt+R) renames the original symbol instead of saving a pair. The same list appears when a rename leaves the open function without a pair.
- References read from the original's bytes, with nothing in the mapping, are marked. **Mapping > Add the missing references…** and `missing-references` add those that agree with your object.
- Tooltips in an asm diff show numbers in decimal and the instruction's address. **Copy bytes** and **Copy address** are on the right-click menu.
- Setting a larger size grows the symbol's allocation over free bytes in the same undo step. Edit requests do this with `grow = true`, and refuse a size past the allocation without it.
- **View > Mapper** and **View > Comparison** switch windows.

### Comparison

- Calls and jumps without a relocation, as ML and TASM write them, compare as the symbol they land on.
- Pointers to numbered code labels such as `$L122479` compare as a function plus an offset, so exception tables match when only the label numbers differ.
- Static functions use the size recorded in your object, so they no longer read **size unconfirmed** when their bytes differ.
- Static guards pair by references, and switch byte tables no longer lose the zero selectors at their end.
- A call to an old C name such as `_open` matches `__open` when the mapping records the library alias. `link-aliases` records the aliases from a library such as `OLDNAMES.LIB`.
- A reference to your own static no longer counts as a mapping cause when the original refers to another module's symbol of the same name.
- VC6 `__real@` names for infinity, NaN and values wider than their stored bytes are read instead of refused.
- Library members can be given by file name or with either slash, and a single-symbol comparison finds the member that defines the symbol.

### Project scores

- A second name for code that an object already defines no longer counts as a missing function. On Tiberian Sun, Code fuzzy rises from 11.60% to 98.84%.
- **Data** counts data that no object defines, and scores short of 100% no longer round up to 100.00%.

### Linked exe

- A refresh is faster and uses less memory: 29 s instead of 35 s on Tiberian Sun and 32 s instead of 48 s on Red Alert 2 with one object changed. When nothing changed, it shows the last results again. **Full comparison** (Shift+F5) always reads everything.
- Red Alert 2 opens with its objects: an objects list can now be up to 1 GiB.
- **To do** lists missing and extra imports, and no longer reports import thunks that only moved.
- **Prepare objects list** finds libraries in **Library paths** and no longer pins the linker map.

### Mapping and export

- An allocation can be marked as **COMMON**. Export then writes its symbols as COFF COMMON symbols, in the order that makes LINK give them their original addresses.
- A relocation can record the library alias that the original call used, such as `_stricmp` for `__stricmp`, and export writes it. `reference-aliases` fills these in from your rebuilt objects.
- An absolute symbol such as `__except_list` can have the module that defines it, and export writes it there.
- **Name as string literal** and `literal-names --symbol` give data its VC5/VC6 string literal name.
- Renaming a symbol in a large mapping takes about 80 ms instead of 1.1 s on Tiberian Sun.
- Undo and Redo restore a symbol's lead and a module's origin.
- A mapping file that is nearly full splits when its first alias or COMMON allocation is added, instead of refusing the save.

### Switch and comparison storage

- Checking a stored proof again no longer runs out of steps because the project is large, and the error for a stale proof says which record and owner it is about.
- Setting the size of a symbol that a proof only refers to, such as a function it calls, renews that proof in the same undo step when the original image is attached.
- A preview takes up to 1,023 prerequisite operations, and one record up to 256 indirect call sites.

### Service and MCP

- `service.activity` lists the open, attach and commit requests that are running.
- A damaged operation journal file is reported with its reason, and `operation.abandon_unknown` can set it aside, so it no longer blocks the project.

### Version

- **Help > About diffzilla** shows the version, commit, build date and Qt version. `--version` tells local builds apart.

## 0.4.3

- The `coverage` command reports native bytes by PE section and can list unmapped ranges with their owners and neighbouring symbols. With calculated fill, Tiberian Sun `.text` coverage rises from 96.08% to 99.99%.
- The `switch-storage` command previews reviewed jump tables and saves verified function ownership in one undoable change.
- Sized data symbols can include bytes before their linkage address. The `symbol-leads` preview finds vftable locator slots, checks rebuilt COFF for a matching relocation, and accepts relocation-stripped images. On Tiberian Sun it found 895 slots, 889 with rebuilt evidence. Applying those added 3,556 `.rdata` bytes to symbols; all 889 vftables were still exact and the strict score rose from 93.931% to 93.936%.
- Claims record unidentified bytes with separate identity and extent grades. The Tiberian Sun check accounted for 2,104 previously unmapped bytes in `.data`. Annotation-only edits reuse saved comparisons.
- Export no longer reports resource directories, entries and payloads as data without relocation evidence. RVAs inside `.rsrc` get their own `resource-tree-offset` warning and still export as plain numbers. On Tiberian Sun the 120 old warnings became 21 tree offsets.
- Refreshing match scores no longer fails with "Native report unexpectedly materialized the mapping" when another window or comparison reads the same mapping at the same time.
- After some mapping edits, such as renaming a module, the Project page no longer says "Background preparation is off because the mapping size could not be measured." and no longer turns off its reuse of earlier work for that comparison.
- After a mapping edit, **Compare everything** reads unchanged objects again when their data was dropped from the cache. After a module rename in a 423-object project, unfinished rows fell from 5,754 to 13, matching the first comparison, and out-of-date rows fell from 7,503 to zero.
- Comparing a whole project that uses replicated definitions is much faster. The report prepared the project's replica routes again for every symbol without a recorded size; the comparison now prepares them once and the report uses those. Preparing them reads the replicated records once, not several times for each group. On a 423-object VC6 project, an image comparison that had not finished after 47 minutes takes 45 seconds.
- **Compare everything** in the comparison workspace no longer copies the original executable and the object once for every definition while it records what each one depends on. On the same project, the first comparison goes from 125 to 100 seconds.
- **Compare everything** compares definitions in batches and speeds up cache eviction and display of the results. On the same project, the first comparison goes from 95 to 84 seconds.
- The Project page reuses saved comparisons with type PDB discovery on. On a 423-object project, it shows scores in 8 seconds instead of 90 when reopened.
- The Project page shows scores before saving the report and reuses saved scores on an unchanged refresh. On the 423-object project, an unchanged refresh takes 7 seconds instead of 124.
- Renaming a module on the Project page updates its name in the report without comparing the objects again when the same policies still apply. The report can be reused after saving and reopening. On the 423-object project, the refresh takes 9 seconds instead of 95.
- After a scoring edit, **Compare everything** reuses completed results for objects whose inputs and mapping dependencies are unchanged. Resizing one symbol in the 423-object project took 55 seconds, with 88 objects recomputed and 335 reused.
- Object and Symbol comparisons reuse prepared replica routes. An object with a verified Project result opens immediately, and refreshing an open object after a rebuild with changed bytes fell from 32.19 to 6.74 seconds on a 423-object VC6 project.
- Project comparisons use less memory while publishing scores. On the 423-object project, an unchanged refresh reuses the parsed report and takes 3.7 seconds.
- Project refreshes finish reports faster. On a 423-object project, reading score history after a symbol-size edit fell from 8.7 seconds to 0.7 seconds.
- Applying a name refreshes scores faster when the edit leaves replica routes valid. On a 423-object VC6 project, the open object refreshed in 5.33 seconds, down from 27.13 seconds.
- The Project page saves results faster in the background. On a 423-object project, saving after a module rename fell from 14.5 to 11.6 seconds and saving after a symbol-size edit fell from 10.7 to 7.6 seconds.
- The Project page reuses saved comparisons after descriptive edits. Adding a note on a 423-object Tiberian Sun project reused all 423 results and reduced Ready time from 61.99 to 7.13 seconds.
- The Project page updates a saved report after a module rename and reads a smaller score history after a symbol resize. On a 423-object Tiberian Sun project, a rename reached Ready in 10.73 seconds, down from 55.58, and reading score history after a resize fell from 2.03 seconds to 0.32.
- The Project page reuses saved replica routes after mapping edits. On a 423-object Tiberian Sun project, adding a data symbol cut route preparation from 28.04 seconds to 1.39. Resizing an unrelated paired function reused all 17 group proofs and cut route preparation from 16.88 seconds to 0.99.
- The Project page reuses unchanged mapping record digests when finishing reports. On a 423-object Tiberian Sun project, finishing after a one-byte function resize fell from 11.97 seconds to 9.31.
- The Project page shares coverage ranges with the report. On a 423-object Tiberian Sun project, peak private memory through Ready fell by 50 MiB on the first comparison and 93 MiB after a one-byte function resize.

## 0.4.2

- The application has a new icon, drawn separately for small sizes so it stays sharp at 16, 32 and 48 pixels.
- Reports use the recovered layout of an inline switch table when they measure coverage, as the comparison does. Before, a function that compared exact with such a table could stop the whole report with "Unproven exact native report scope".
- The text report says which units each strict figure counts: "X% strict, all units (D% project units; L% library units)", or "selected unit" with `--unit`. The `measured` line starts with "Project units:". The JSON does not change.
- Storage that lies wholly past its section's stored bytes (`SizeOfRawData`) is zero-filled at load, so it is compared as BSS on the original side, whatever the mapping records. Create module records such allocations as BSS, Create allocation and Define data propose BSS for them, Check says to set a data record there to BSS, and the allocation inspector can change the kind. A range that crosses the boundary keeps the recorded kind, with a note.
- Replicated review fingerprints leave out names, historical range rows and allocations that own no copy, role or field. Renaming a module, copy, initializer or unit, removing a range row or editing an unrelated allocation leaves a policy current. Records with the old fingerprints still verify. `diffzilla replicated --refresh`, and **Refresh fingerprints** in the Replicated groups window, move current records to the new fingerprints as one undoable edit. A stale policy now says which facts changed, with the old and new value for each copy or role when the reviewed values are saved on this machine.
- Edit requests take `op = "range"` to remove a historical range row or give it to another module. A refused module removal lists the range rows that still refer to the module.
- With **Automatically refresh only the open object**, each opened object keeps its fresh result until it or the mapping changes, within a memory budget. Before, only the last two were kept. An out-of-date symbol shows its last comparison, marked out of date, instead of an empty Symbol page.
- The problems box in Settings fits its text, up to its maximum height, and then scrolls.
- A unit, package or linked report no longer stops with "Unproven exact native report scope" when one scope marked exact fails the exact check. That scope counts as the first state that applies, such as `size-diff`, and never as exact. Its row and `action_required` give the unit, the scope and each failed condition with its values. The report is written, other units keep their scores, and `diff` exits 1. Other report refusals now give the unit and scope too.
- Unit and package reports list a COMDAT copy whose name the mapping gives another module as a `discarded-duplicate` row, apart from rebuilt-only rows and outside the denominator, with its own summary count. A report of all units warns when the copies of a name differ ("copies differ; link order decides") or when only another module's object has one. On a 600-unit VC6 project, the strict score of all units goes from 94.94% to 98.16% (project units 95.02% to 98.31%, library units 90.99% to 91.24%): 10,855 discarded copies with 378,197 rebuilt bytes leave the rebuilt-only rows, which go from 11,642 to 786. On a smaller VC5 project, 272 copies with 2,575 bytes are set aside and the score goes from 98.27% to 98.33%.
- Unit, linked and package reports apply `diff/own.csv` marks as image mode does. A marked row has the state `not-in-original`, leaves the rebuilt-only count and the denominator, and is counted on its own summary line. A report of all units lists the marks that matched nothing under `unused_own` and `action_required`. Package diffs read marks with `--own-file`.
- Dynamic initializers (`_$E`) pair by their slot's place, then by use site, and only then by name. A name pair is refused when links place that rebuilt initializer elsewhere. Reports count each way under `initializer_pairing`, with the reasons slot targets had no slot pair. On a 600-unit VC6 project, 343 initializer rows change: most now pair by link with the same partner, 5 rebuilt-only rows find their original, and one name pair is refused. The strict score of all units goes from 98.271% to 98.273%. On a smaller VC5 project, the 14 initializers pair by use site with unchanged scores.
- `diffzilla replicated --all --readopt`, and **Re-adopt stale choices** in the Replicated groups window, re-adopt every stale recorded policy whose review passes again, each after the groups it reads, as one undoable edit. `--all` alone previews the same passes and lists each group as current, re-adopted, waiting for a group it reads, or refused with the reason. Groups without a recorded policy are left out. A single adoption refused because a group it reads has no current single policy now says which group to adopt first.

## 0.4.1 - first public release

- Map functions, data and references in a PE32/x86 executable. Review changes in the desktop editor and save a revision 2 project.
- Compare original code and data with rebuilt objects. Review instruction, byte and relocation differences and inspect typed data when matching CodeView evidence is available.
- **Refresh after mapping edits** compares again after each mapping edit. Turn it off to refresh only with F5. It applies to every project and window.
- Turn on **Automatically refresh only the open object** to keep automatic comparisons focused on the affected object you have open. Use **Compare everything** to update project totals and coverage.
- Compare relocations to file-scope statics whose `$S` numbers changed when both targets are verified in the same module.
- Compare original and rebuilt executables by file bytes or same-RVA image bytes, with optional exclusion rules, linker MAP evidence and mapped-symbol or unit comparisons.
- Export individual modules or the whole mapping as i386 COFF objects with package metadata.
- Script project operations through the CLI or the optional local MCP server.
- Each release is a zip for 64-bit Windows with the editor, the `diffzilla` CLI, `diffzilla-record` and `diffzilla-service`, and the license of every bundled dependency.
