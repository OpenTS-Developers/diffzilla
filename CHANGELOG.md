# Changelog

## 0.4.0 - first public release

- Map functions, data and references in a PE32/x86 executable. Review changes in the desktop editor and save a revision 2 project.
- Compare original code and data with rebuilt objects. Review instruction, byte and relocation differences and inspect typed data when matching CodeView evidence is available.
- Enable **Automatically refresh only the open object** to keep automatic comparisons focused on the affected object you have open. Use **Compare everything** to update project totals and coverage.
- Compare relocations to file-scope statics whose `$S` numbers changed when both targets are verified in the same module.
- Compare original and rebuilt executables by file bytes or same-RVA image bytes, with optional exclusion rules, linker MAP evidence and mapped-symbol or unit comparisons.
- Export individual modules or the whole mapping as i386 COFF objects with package metadata.
- Script project operations through the CLI or the optional local MCP server.
