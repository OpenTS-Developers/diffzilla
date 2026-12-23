# Documentation

diffzilla helps you rebuild a PE32/x86 program from source. You map the original executable's functions, data and references, compare them with the objects your source build produces, fix what differs, and export i386 COFF objects from the saved project.

New here? Start with [Getting started](manual/getting-started.md). Words you don't know are in the [glossary](reference/glossary.md).

## Guides

### Start

| Guide | Use it to |
|---|---|
| [Getting started](manual/getting-started.md) | Walk through the whole workflow once: map, compare, fix and export. |
| [Project settings](manual/project-settings.md) | Set the paths and defaults the comparisons and builds use, and choose a theme. |

### Map the original

| Guide | Use it to |
|---|---|
| [Using the mapper window](manual/map-editor.md) | Find your way around the mapper: listing, panels, navigation and inspectors. |
| [Mapping code and data](manual/map-code-and-data.md) | Define modules, functions, data and references, and review what the analysis proposes. |
| [Importing a names list](manual/map-importing.md) | Label known addresses from a CSV file. |
| [Naming an original without names](manual/map-without-names.md) | Find the names from your own objects when you have no list of them. |

### Compare objects

| Guide | Use it to |
|---|---|
| [Comparing objects and symbols](manual/compare-objects.md) | Open the comparison workspace and learn the compare, fix and rebuild loop. |
| [Reading a symbol comparison](manual/compare-symbols.md) | Read rows, marks and chips, move around, and pair symbols. |
| [Fixing differences](manual/compare-fixing.md) | Fix the mapping from a row, create a module, mask bytes, and rebuild. |
| [Comparing the whole project](manual/compare-project.md) | Compare every object and use the **All symbols** and **Coverage** tabs. |
| [Placing rebuilt code](manual/compare-placing-code.md) | Find where rebuilt code belongs and move code to the right module. |
| [Tracking progress](manual/compare-progress.md) | Read the progress figures and show match scores in the mapper. |
| [Comparing data](manual/compare-data.md) | Use the Hex, Words, Strings and Typed views, PDB types and type builds. |
| [Comparing packages, libraries and original code](manual/compare-other-inputs.md) | Compare an export package, a library member, or two parts of the original. |
| [How scores work](manual/compare-scores.md) | Understand the percentages, the chips, padding, numbered names and sizes. |

### Compare linked executables

| Guide | Use it to |
|---|---|
| [Comparing linked executables](manual/linked-compare.md) | Open the Linked exe page and read its results. |
| [Finding what stops a byte-identical file](manual/linked-todo.md) | Work through the **To do**, **Whole image**, **Headers** and **Sections** tabs. |
| [Comparing objects and symbols in the linked exe](manual/linked-symbols.md) | Score objects and symbols in the linked build. |
| [Adding a MAP and an objects list](manual/linked-map-and-objects.md) | Give the comparison the linker map and the objects used for the link. |
| [Checking imports and resources](manual/linked-imports-resources.md) | Compare import tables and resources. |
| [Saving resources as a RES file](manual/linked-res-export.md) | Write the original's resources as a RES input for your link. |
| [Excluding reviewed differences in the linked exe](manual/linked-masks.md) | Use PE rules and masks. |
| [Comparing linked executables from the command line](manual/linked-command-line.md) | Run the same checks in scripts. |

### Build

| Guide | Use it to |
|---|---|
| [Building from the comparison workspace](manual/build-from-workspace.md) | Set up, approve and run your build command. |
| [Setting up the build environment](manual/build-environment.md) | Give the build a VC5, VC6 or Watcom environment. |
| [Working on a Watcom program](manual/build-watcom.md) | Go from an executable built with Watcom 10.5 or 10.6 to a first function that matches, and link exported objects with WLINK. |
| [Filling a command from compile records](manual/build-compile-records.md) | Use `compile_commands.json` or a recorded build for a command or a type build. |
| [Sharing build commands with the project](manual/build-shared-commands.md) | Save commands in the project for everyone to approve. |
| [Rebuilding when a source file changes](manual/build-on-source-change.md) | Build automatically when you save a source file. |

### Save and export

| Guide | Use it to |
|---|---|
| [Checking, saving and undoing](manual/project-saving.md) | Check the mapping, save it, undo, and handle changes from elsewhere. |
| [Exporting objects](manual/project-exporting.md) | Write an export package and relink with rebuilt objects. |

### Automate

| Guide | Use it to |
|---|---|
| [Working from the command line](manual/script-command-line.md) | Script project work: inspect, edit, import, check and export. |
| [Automating with MCP](manual/script-mcp.md) | Connect an MCP client to diffzilla. |

## Reference

| Reference | Look up |
|---|---|
| [Glossary](reference/glossary.md) | Terms, other names, and on-screen states with their report values. |
| [CLI](reference/cli.md) | Command synopsis, global options, exit status and the list of commands. |
| [Project commands](reference/cli-project.md) · [Mapping commands](reference/cli-mapping.md) · [Export commands](reference/cli-export.md) · [Build commands](reference/cli-build.md) | Options for each command group. |
| [Diff command](reference/diff-command.md) · [Diff reports](reference/diff-reports.md) · [Diff type inputs](reference/diff-types.md) | Comparing and reporting from the command line. |
| [Comparison workspace](reference/comparison-workspace.md) | Sources, pairing, masks, refresh rules, caches and limits. |
| [Comparison scores](reference/comparison-scores.md) | Scores, criteria, padding, progress figures, chips, numbered names and sizes. |
| [Comparison evidence](reference/comparison-evidence.md) | Compiler preimages, packages, weak references, folds and other special inputs. |
| [Linked comparison](reference/linked-comparison.md) · [Linked inputs](reference/linked-inputs.md) · [Linked objects and symbols](reference/linked-objects-symbols.md) · [Linked imports and resources](reference/linked-imports-resources.md) | The Linked exe page and linked mode. |
| [Build commands](reference/build-commands.md) | Build panel and Build commands window, placeholders, approval and environments. |
| [Project format](reference/project-format.md) | Revision 2 TOML and CSV files: manifest, mapping files, IDs, validation and digests. |
| [Comparison settings](reference/diff-settings.md) | `diff.toml`, pairs, masks, PE rules, shared build commands and linked outputs. |
| [Mapping records](reference/mapping-records.md) · [Storage proofs](reference/storage-proofs.md) | Folds, grouped sections, library modules, generated roles, weak externals, replicated definitions, and reviewed storage proofs. |
| [Edit requests](reference/edit-requests.md) | Grouped edit operations. |
| [Export package](reference/export-package.md) · [Export package features](reference/export-package-features.md) | Package records, joins, hashes and feature tables. |
| [MCP](reference/mcp.md) · [MCP jobs](reference/mcp-jobs.md) · [MCP review tools](reference/mcp-reviews.md) | Tools, resources, paging, quotas and errors. |
| [Supported formats and limits](reference/supported-formats.md) | What diffzilla reads and writes, and analysis limits. |

## Develop

| Page | Covers |
|---|---|
| [Building](development/building.md) | Dependencies and CMake options. |
| [Testing and verification](development/testing.md) | The test suite and separate checks. |
| [Architecture and API boundaries](development/architecture.md) | Library boundaries and snapshot ownership. |
| [C++ core model and COFF writer](development/core.md) | The export plan and COFF writer. |
| [Listing, discovery and analysis](development/analysis.md) | Listing, discovery and reference scanning. |
| [Transactions, Save and recovery](development/transactions.md) | Locking, publication, undo and recovery. |
| [Comparison internals](development/comparison-internals.md) | Read workers, caches and refresh internals. |
| [OMF objects and libraries](development/omf-objects.md) | The OMF readers and their comparison model. |
| [GUI design guide](development/design-guide.md) | Controls, wording and themes. |
| [Docs style guide](development/docs-style.md) | How guides, references and model pages are written. |
| [Behaviour models](model/README.md) | The rules and examples the spec tests check. |
| [Contributing](../CONTRIBUTING.md) | Repository guidelines. |
| [Dependency provenance](../third_party/qt/README.md) | Third-party source notices and Qt distribution terms. |

The [MIT licence](../LICENSE) covers the application source. Dependencies have their own terms.

[Project overview](../README.md) · [Changelog](../CHANGELOG.md)
