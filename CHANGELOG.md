# Changelog

## Unreleased

- Project scores no longer count a second name for code an object already defines as a missing function. Vector deleting destructors that the linker resolved to the scalar ones were measured as far longer than they are. On Tiberian Sun, 719 such names added 20 MB to 2.7 MB of real code: Code fuzzy rises from 11.60% to 98.84% and Code exact from 8.80% to 74.98%.
- **Data** on the Project page counts data no object defines, as **Functions exact** counts missing functions.
- Scores short of 100% no longer round up to 100.00% on the Project page, in the object tree and on the Object page.
- The Summary legend says the bar counts functions, and gives data not in any object separately. Its **No pair** count includes an initializer slot with no pair, so it matches the **No pair** tab.
- The objects treemap gives an object with data and no scored code its data score instead of **Defined, no score**. **Libraries** and **Made by the linker** read **not built** when none of their code is in a compared object.
- Opening another symbol clears the Symbol page while its comparison is prepared, so the last symbol is no longer shown under the new one's name.
- Saved Project page results from 0.4.3 are compared again, so a project shows the corrected figures after the update.
- **Pair with…** and **Mark not in the original** on the **No pair** tab turn off while the comparison is older than the mapping, and their tooltip says why. They turn on again when the refresh arrives, which keeps the selected row, so the next row can be paired. A refused click shows the reason instead of doing nothing.
- A long symbol name no longer widens the **Name** column on the Object page, the **No pair** tab and the module review past 60 characters. The tooltip shows the whole name, and the column can still be dragged wider.
- A switch or comparison storage relation keeps its row in large projects. The comparison read for one owner scanned the whole mapping and ran out of that owner's step limit, while the preview and `check` succeeded.
- The "Claim overlaps" refusal gives the overlapping range in hexadecimal and points to `split-claim`.
- A library that defines a common symbol (for example VC5 LIBC.LIB) no longer ends the comparison.
- When the open object is rebuilt, the comparison workspace compares that object first and shows it, then compares the project in the background. On a 487-object project, a rebuilt object's new scores appear on the Object page after 3 seconds instead of 75, and on the Symbol page after 5 seconds.
- The Object page no longer freezes the window when scores go out of date. Marking 1,000 rows measured every row again for each one; on a 487-object project the longest pause after a rebuild falls from 23 to 2 seconds.
- A rebuild that moves the open function in the object's symbol table no longer says the function is gone. While the object is still being written, the Symbol page says it is waiting for the build instead.
- An object written by another program is read half a second after its last write, as documented, instead of two seconds.
- Opening a COMDAT function compares only that function, not its whole object. On a large object this takes 2 seconds instead of 10.
- With **Automatically refresh only the open object** on, a rebuilt object no longer reads every other object again: one read instead of 252.
- On the **Linked exe** page, a vftable slot that points to a weak vector deleting destructor (`??_E…`) now takes the address of the map line with that name, or of its default (`??_G…`). It no longer shows as a raw address, and the vftable scores as in object mode.
- Objects lists that **Prepare objects list** and `link-inputs` draft no longer pin the linker map, so the next build no longer refuses them. The page removes the pin from lists it drafted before. A list that pins another map by hand is still refused, and the message names the list and the map and says what to do.
- While the **Linked exe** page compares, a line with a bar in place of the status line says what is being read or compared, with counts, on every tab.
- The **To do**, **Objects** and **Code / data** tabs offer **Prepare objects list** when the objects list is refused or its path is cleared, not only when no list was chosen.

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
