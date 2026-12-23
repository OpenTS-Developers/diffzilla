# Architecture and API boundaries

The native application is a stack of C++20 libraries with a CLI and an optional Qt Widgets editor. The core validates export plans and emits i386 COFF. It has no project-file, image-parser, Python or GUI dependencies.

| Library | Role |
|---|---|
| `diffzilla_core` | Validates export plans, evaluates relocation intent, writes deterministic i386 COFF and implements diff mask rules. |
| `diffzilla_process` | Runs child processes with per-child environments, limited output and cancellation. |
| `diffzilla_build_commands` | Validates build commands, reads compiler records and prepares compile inputs. |
| `diffzilla_build_settings` | Reads build settings and binds recorded compile commands to mapped units. |
| `diffzilla_image` | Parses PE32/i386 images, resolves RVA backing and reads imports and resources. |
| `diffzilla_value_search` | Finds the list of values that a `switch` of a Watcom compiler searches. |
| `diffzilla_diff` | Reads rebuilt objects and compares code, data and linked PE inputs. |
| `diffzilla_model_read` | Implements shared read views of project records. |
| `diffzilla_project` | Loads and edits projects, validates mapping facts and plans and publishes export packages. |
| `diffzilla_code_analysis` | Decodes x86 control flow and checks switch storage and code layout. |
| `diffzilla_listing` | Builds address indexes, serves decoded listing pages and scans for reference fields. |
| `diffzilla_diff_report` | Aggregates comparison results and computes score deltas. |
| `diffzilla_diff_project` | Adapts mapping and listing data for comparisons and prepares reviewed mapping repairs. |
| `diffzilla_diff_report_project` | Runs project and linked-image comparisons and builds reports from mapped and rebuilt inputs. |
| `diffzilla_diff_package` | Reads saved export packages and resolves their COFF joins for comparison. |
| `diffzilla_query` | Provides paged catalogs, inspection and atomic record definitions. |
| `diffzilla_type_build` | Runs compiler-backed type builds and collects their evidence. |
| `diffzilla_service` (optional) | Coordinates project sessions, guarded drafts, saved-input jobs and native JSON-RPC. |
| `diffzilla_symbol_names` (GUI) | Prepares display names and signatures for MSVC symbols. |
| `diffzilla_gui_theme` (GUI) | Provides theme tokens, styles and shared comparison controls. |
| `diffzilla_output_reads` (GUI) | Coordinates reads of rebuilt outputs with build activity. |
| `diffzilla_directory_watch` (GUI) | Delivers directory change notifications. |
| `diffzilla_build_ui` (GUI) | Presents build settings, compile commands, build progress and diagnostics. |
| `diffzilla_gui` (GUI) | Implements the mapper and comparison workspace, with background editing and read tasks. |

## Drafts and loaded snapshots

`Project` is an editable value. Its `files` and `digest` describe the loaded origin. Editing its records leaves those origin fields unchanged. `ProjectSnapshot` shares a const loaded project. `load_project_snapshot` and a successful commit supply snapshots. `save_project_new` publishes a new directory. Load that directory to get a snapshot for export.

`ProjectEditor` applies each edit to a private candidate and validates the complete group before publishing a new draft. Undo and redo track changed records. `ProjectReadView` can expose rows from a saved or edited revision. A background reader should own that revision for as long as it uses borrowed rows.

The GUI's `RevisionEditor` uses indexed tables for common symbol, module, reference and allocation edits. Those paths update and validate the affected rows. A rename that changes only symbol names also stays on the indexed tables in a mapping with weak externals, replicated definitions, generated roles, library modules, grouped section names or absolute references: no rule of those features reads a symbol's name except the weak one, which is checked again in full. Other edit paths use a materialized project. Listing indexes can reuse unchanged rows when a new revision shares the same image and compatible tables.

`create_project` returns an unsaved mapping for the supplied image. `seed_imports` adds PE import facts to a draft. Publish a new mapping with `save_project_new`. For an existing mapping, prepare changes from the editor draft and publish them with `commit_project_changes`. `PeImage` exposes const views over parsed bytes and section metadata. Attaching the image provides the backing and identity used for analysis and export.

The project format is [revision 2](../reference/project-format.md). The full digest includes saved comparison settings and decisions. `mapping_digest` excludes the shared diff namespace, so those edits do not change the mapping's provenance. Use the full digest for write guards.

## Planning and publication

`check_project` checks project structure and reports unresolved mapping facts. Module checks include the dependencies needed by that module. `prepare_module_export` builds the export plan and supplies its diagnostics. A whole-project export records blocked units alongside the units it can export. An export of one blocked unit fails.

The writer validates the plan at its public entry point. It uses profile 8 for ordinary objects and profile 9 when the object contains weak externals. The package translates the writer's section and raw symbol indices into join tables. Publication stages the complete package before moving it to its destination. See the [core contract](core.md) and [package format](../reference/export-package.md).

`prepare_project_changes` compares a draft with its loaded base. It reuses unchanged partition bytes and produces a byte-level file changeset for commit. The loaded revision and its origin digest anchor that comparison.

The project layer stages new directories before publication. Updates to an existing mapping use the native lock and journal. Readers acquire the lock to read a consistent set of file bytes, and decode the model after releasing it. See [Transactions](transactions.md) for read-time overlays and recovery.

`refresh_project_snapshot` can reuse the previous snapshot when the file metadata it read and the local settings match. Its optional observer sees the preflight traversal before the lock is acquired. The locked read lists the metadata again on its own.

## Analysis and comparison

The [listing and analysis layer](analysis.md) reads mapping records and the attached image. `scan_references` records discovered fields as accepted rows, with a target when the analyzer can choose one and without one otherwise. A later binding or rejection records the user's decision. A new scan can withdraw an unbound field from its own earlier scan when it falls inside the current scan scope and no longer appears in the results.

The comparison engine works on objects already read into memory. Project adapters supply inputs from a saved project or an applied draft. Package adapters read saved objects and their joins. The CLI and the Qt workspace share the native comparison libraries.

In the mapper, **View > Compare linked exe** opens the **Linked exe** page. That page compares the original image with a linked output, and accepts an optional MAP file and objects. The GUI also offers reviewed build commands through its build controls. See the [comparison guide](../manual/compare-objects.md), [linked comparison guide](../manual/linked-compare.md) and [build workflow](../manual/build-from-workspace.md).

## GUI and service

The mapper and comparison workspace share a `ProjectContext` and `Session`. The session's worker handles native editing and queries. Qt models use the returned presentation data on the GUI thread. Request and revision checks prevent out-of-date results from becoming the active view. Saved metadata probes run on a separate worker and report external changes for the editor to act on.

The optional native service uses shared project coordinators and separate draft histories. Jobs read the saved inputs for analysis or export. Function discovery returns a proposal for the view it read. Reviewed promotion checks that the draft and image still match the proposal before applying an edit group. The optional Python MCP adapter exposes the service through a fixed tool catalog. See the [MCP reference](../reference/mcp.md).

## Public interfaces and origin guards

| Headers | Interfaces |
|---|---|
| [`model.hpp`](../../include/diffzilla/model.hpp), [`coff.hpp`](../../include/diffzilla/coff.hpp) | Export plan, relocation arithmetic and COFF writer |
| [`project.hpp`](../../include/diffzilla/project.hpp), [`project_read.hpp`](../../include/diffzilla/project_read.hpp), [`changes.hpp`](../../include/diffzilla/changes.hpp), [`edit.hpp`](../../include/diffzilla/edit.hpp) | Loaded snapshots, read views, drafts and saved changes |
| [`operations.hpp`](../../include/diffzilla/operations.hpp), [`metadata.hpp`](../../include/diffzilla/metadata.hpp) | Typed edit operations and auxiliary record schemas |
| [`query.hpp`](../../include/diffzilla/query.hpp), [`listing.hpp`](../../include/diffzilla/listing.hpp), [`discovery.hpp`](../../include/diffzilla/discovery.hpp), [`scan.hpp`](../../include/diffzilla/scan.hpp) | Catalogs, listing queries and limited discovery |
| [`service.hpp`](../../include/diffzilla/service.hpp), [`service_jobs.hpp`](../../include/diffzilla/service_jobs.hpp) | Shared native service and background jobs |

The [CLI reference](../reference/cli.md) documents the command-line entry points. Separate verifiers for COFF output, relocations and packages run through the developer tools in [Testing](testing.md).

[Documentation index](../index.md) · [README](../../README.md)
