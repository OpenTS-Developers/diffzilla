# Changelog

## 0.4.5

Projects from earlier versions open as before. A project whose compiler is set to Watcom, and an export package of one, needs 0.4.5 or newer; earlier versions refuse it. Saved results are compared again once after the update.

Two stricter rules can lower a score in any project. They are described under **Comparison**, and each affected row says why.

### Watcom and OMF

- Programs built with Watcom C/C++ 10.5 or 10.6 can be mapped, compared and exported. Set the compiler with `diffzilla set-compiler` or `[toolchain] compiler` in `project.toml`. The new guide [Working on a Watcom program](https://github.com/OpenTS-Developers/diffzilla/blob/v0.4.5/docs/manual/build-watcom.md) goes from the original executable to a first function that matches.
- Objects from Watcom 10.x can be compared, with source lines. OMF libraries such as `clib3r.lib` are accepted wherever a `.lib` file is. A 16-bit module or one with 48-bit pointers is refused with a reason.
- Executables linked by WLINK open as the original or the rebuilt file, and WLINK's linker maps work for linked comparison and for drafting an objects list.
- Jump tables that Watcom puts in front of a function belong to that function and are compared slot by slot, also for a `switch` that searches a list of values first. `symbol-leads` and names-list imports find and record them.
- A function without a recorded size counts as exact when the original itself shows where it ends. If it doesn't, the row reads **bytes match (size unknown)** and the tooltip says what to do.
- Strings and other constants without a name are compared by their contents. **Create module** proposes allocations for them.
- The static initializer that every object has under the same name can be named, compared and given to its module.
- An operand such as `[_height-3]` or `[eax+_table-4]` matches when both sides lead to the same place.
- `link-aliases` finds second names in OMF libraries, such as `free_` and `_nfree_`, and `import-names` reads Watcom's import libraries.
- The window shows readable forms of Watcom C++ names, such as `List<Unit>::Add`, and searches find them.
- **Build commands** can add the variables of Watcom 10.5 and 10.6. The **Issues** tab reads the messages of Watcom's tools and of Turbo Assembler.

### Originals without names

- An original without names can be named from your objects. `diff --mode image --name-proposals --locate` and **Apply names in the mapping…** also list functions that have no pair, found by their code. A row is ticked only when something confirms it, and `reason` says what. The new guide [Naming an original without names](https://github.com/OpenTS-Developers/diffzilla/blob/v0.4.5/docs/manual/map-without-names.md) has the steps.
- The **Apply names** window has a filter, sorts by column, and can tick the selected rows together.
- Name proposals also give statics as statics, sizes of variables, and other names that an object has for the same place. They no longer tick a row that would rename a symbol.
- Names lists can have the columns `binding` and `second_name_of`. **File > Import names list…** can also read the names from an executable in which Watcom's linker left debug information.

### Comparison

- **Stricter:** a reference to an external that your object doesn't define no longer matches a static that a module owns in the mapping, because the linker could not connect the two. If the symbol is not a static in the original, set its binding to **External**. If it is one, your object needs its own.
- **Stricter:** a static of your object matches a symbol by name only when nothing speaks against it. If another of your objects has a different static with that name, or the mapping has several, the row is **incomplete** until the symbol and the functions that use it have their modules.
- A call without a relocation that leads into its own function, such as a recursive call in assembler code, matches when both sides lead to the same row.
- Jumps and calls without a relocation also match with an 8-bit distance, when several symbols start at one address, and into the middle of an instruction.
- A call to a static that the linker folded with functions of other modules matches the static in your object, if the reference has a reviewed choice of that fold member.
- A VC6 class hierarchy descriptor (`??_R3`) counts as exact when only the flag for a repeated base class differs and both sides have a repeated base class. The row has the mark `F` if the rest of it is equal.
- A data row that matches through the default of a weak reference says so, such as `first {weak -> __purecall}`, and **Line up equal bytes** follows the same rule.
- When two different linkage names read the same, such as `_Open@8` and `@Open@8`, the window shows both in full.
- An image comparison says on a row without a pair when the mapping has the same name as a static and your object as an external, or the other way round.

### Building

- A failed or cancelled build no longer closes the open function when it deleted the object. The last diff stays at the same row, and the banner says that it is from before the build. The next good build updates it in place.
- The Project page, the Object page and the tree go on showing the last scores of a missing object, marked out of date, and the project totals include them. **F5** removes a missing object, except the open one and those that the last failed build deleted.
- **Build when a source file changes** no longer turns itself off after a comparison, ignores files written again with the same content, and builds every change made during or just after a build.
- An object that is rewritten several times in quick succession no longer crashes diffzilla or leaves the page on an old comparison.
- When a good build moves the open function to another object, the banner offers to open it there.
- Rebuilding a library no longer closes the open function of that library.

### Mapping and export

- `scan --all` reads the code of all modules in one run, and `scan` gives a target to relocations that were stored without one.
- **Create module**, `move-symbol-owner`, `record-sizes`, `scan` and edits in the window work in a project with a claim in a section that they change. Before, they failed with "An edit affecting claims requires the verified original image".
- **Create module** and `move-symbol-owner` leave out an object or library that can't be read and say so, instead of failing.
- **Create module** no longer stores another module's static as the target of code that refers to an address after its start. Before, `check` then reported an error.
- A static that no module owns yet no longer blocks the export of the only module that refers to it.
- Applying a names list that moves many relocations no longer fails with "duplicate stable ID" or "invalid unordered_map key".
- `import-names` tells apart DLL names that differ only in case, and refuses import names that are blank or not valid text.
- `diff --symbol NAME --rebuilt-object OBJ` compares the symbol of that object's module when several modules have one of that name.
- The JSON of `names-list` has version 4, and the service's `diff.name_proposals` takes `locate`.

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
