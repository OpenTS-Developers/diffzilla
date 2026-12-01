# Changelog

## Unreleased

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