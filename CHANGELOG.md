# Changelog

## 0.4.1

- **Refresh after mapping edits** is one setting for every project and window, and the editor remembers it after a restart.
- Each release is a zip for 64-bit Windows. It contains the editor, the `diffzilla` CLI, `diffzilla-record` and `diffzilla-service`, with the license of every bundled dependency.
- When two files in a project contain the same record ID, the error now gives both file names.
- The chip for scores that need a refresh now reads **stale**.
- The documentation is split into task guides and complete references, in plainer English.

## 0.4.0 - first public release

- Map functions, data and references in a PE32/x86 executable. Review changes in the desktop editor and save a revision 2 project.
- Compare original code and data with rebuilt objects. Review instruction, byte and relocation differences and inspect typed data when matching CodeView evidence is available.
- Enable **Automatically refresh only the open object** to keep automatic comparisons focused on the affected object you have open. Use **Compare everything** to update project totals and coverage.
- Compare relocations to file-scope statics whose `$S` numbers changed when both targets are verified in the same module.
- Compare original and rebuilt executables by file bytes or same-RVA image bytes, with optional exclusion rules, linker MAP evidence and mapped-symbol or unit comparisons.
- Export individual modules or the whole mapping as i386 COFF objects with package metadata.
- Script project operations through the CLI or the optional local MCP server.
