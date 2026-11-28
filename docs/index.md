# Documentation

Start with a PE32/x86 executable. Map its functions, data and references, then compare them with objects from your source build. Fix mapping or source differences, compare again, and export i386 COFF objects from the saved project.

## Use

| Guide | Purpose |
|---|---|
| [Getting started](manual/getting-started.md) | Build diffzilla, map the original and compare your first rebuilt object. Includes a [glossary](manual/getting-started.md#glossary). |
| [Mapping code and data](manual/mapping.md) | The illustrated working model: image inspection, output ownership, functions, data and review. |
| [Desktop editor](manual/editor.md) | Current controls for navigation, inspectors, symbol knowledge and reference queries. |
| [Saving and recovery](manual/saving.md) | Drafts, validation, session/receipt undo, external changes and guarded publication. |
| [Exporting objects](manual/exporting.md) | Write a package from the saved mapping and check which modules exported. |
| [Comparing executables in the desktop app](manual/linked-diff.md) | Review link differences in **To do**, inspect symbols and compare file bytes. |
| [Comparing objects and symbols](manual/diffing.md) | Compare code, data and relocations, review mapping fixes, and control [automatic refresh](manual/diffing.md#refresh-only-the-open-object). |
| [Building from the comparison workspace](manual/building-from-diff.md) | Review build commands and compile records for mapped units. |
| [Comparing executables from the CLI](manual/comparing-linked-executables.md) | Compare file identity, inspect MAP and object evidence, and apply reviewed exclusions. |
| [Command-line workflows](manual/command-line.md) | Practical scripted project operations using explicit guards and new destinations. |
| [MCP automation](manual/automation.md) | Optional shared service, independent drafts and saved-input jobs. |

### Choose a starting point

- **Executable only:** create a project, optionally seed import names, and map regions as you understand them.
- **Existing native project:** open it and attach its matching original image. You can browse metadata before attaching the image. Decoding, scanning and export require verified bytes.
- **Export package and rebuilt object:** [open the package for comparison](manual/diffing.md#compare-an-export-package) directly in the desktop app.

## Reference

| Contract | Scope |
|---|---|
| [Native project format](reference/project-format.md) | Revision 2 TOML and CSV with stable identities, ownership, addresses and provenance. |
| [Edit requests](reference/edit-requests.md) | Exact grouped fields, boundary operations and explicit decisions. |
| [CLI](reference/cli.md) | Commands, options, review output, publication guards and exit codes. |
| [MCP](reference/mcp.md) | Tools, resources, paging, handle lifetime, quotas and error/publication contracts. |
| [Export package](reference/export-package.md) | Object/metadata records, writer-index joins, hashes and comparison paths. |
| [Supported formats and analysis](reference/supported-formats.md) | Current input/output subset and analysis limits. |

## Develop

- [Building](development/building.md) covers dependencies and build options.
- [Testing](development/testing.md) covers the configured suite and independent verification.
- [Architecture](development/architecture.md) describes library boundaries and snapshot ownership.
- [GUI design guide](development/design-guide.md) covers controls, wording and themes.
- [Behaviour models](model/README.md) list the rules and examples used by the spec tests.
- [Core C++ model](development/core.md) describes the export plan and COFF writer.
- [Analysis](development/analysis.md) covers listing, discovery and reference scanning.
- [Transactions](development/transactions.md) covers locking, publication, undo and recovery.
- [OMF objects](development/omf-objects.md) describes the reader and comparison model.
- [Contributing](../CONTRIBUTING.md) covers repository guidelines.
- [Dependency provenance](../third_party/qt/README.md) covers third-party source notices and Qt distribution terms.

The [MIT license](../LICENSE) covers the application source. Dependencies have their own terms. Use diffzilla to map PE32/i386 inputs and export i386 COFF comparison objects within the [supported limits](reference/supported-formats.md).

[Project overview](../README.md) · [Changelog](../CHANGELOG.md)
