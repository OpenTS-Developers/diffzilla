# Comparison settings reference

This page describes the files that store a project's comparison settings: `diff.toml`, `.local/diff.toml` and the CSV files under `diff/`. For changing them in the desktop app, see [Project settings](../manual/project-settings.md). The mapping files are in the [project format reference](project-format.md).

## Settings file

`diff.toml` and the optional `diff/pairs.csv`, `diff/ignored.csv` and `diff/masks.csv` store comparison settings. A separate `.local/diff.toml` can override settings for this machine. The reader accepts an optional integer `schema_version` of 1 or 2, which applies to the settings only.

| Setting | Fields |
|---|---|
| Paths | `original`, `source_root` (also `source_folder`), `rebuilt_root` (also `objects_folder`), and the `library_paths` array. In the desktop app, `rebuilt_root` is the **Objects folder**. |
| `[units]` or `[objects]` | Per unit: `object_path` (also `path`), `source_path` (also `source`), boolean `complete`, `type_pdb_path`, and `build_command` ([build settings](#build-settings)). A configured PDB path resolves from the rebuilt root and supplies types to supported CLI and desktop comparisons ([PDBs and types](diff-types.md#pdbs-and-types)). |
| `[criteria]` | Separate booleans `name`, `mapped_address`, `data_value`, `addend`, `storage`, `type` and `relax_externals` ([criteria](comparison-scores.md#criteria)). |
| `padding` | `ignore`, `report` or `objdiff` ([padding policy](comparison-scores.md#padding-policy)). |
| `[masks]` | [Listed masks](#listed-masks) policy and [PE rules](#pe-rules). |
| `[build]` | [Build settings](#build-settings). |
| `[linked]` | [Linked outputs](#linked-outputs). |

- **Paths** use forward slashes and can include `..`.
- **Refused:** unknown fields and wrong scalar types.
- **Digests.** The mapping digest leaves out `diff.toml` and `diff/`. The full saved-project digest includes them, for Save, recovery and stale checks ([snapshot digest](project-format.md#snapshot-digest-and-local-state)).

## Limits

| Limit | Value |
|---|---|
| Path length | 4,096 bytes |
| Physical line in settings TOML and decision CSV | 4 KiB |
| Each CSV part | 512 KiB and 4,096 data rows |
| Settings TOML, and the combined CSV collection | No fixed limit; they can grow with the project |

## Pairs and ignored symbols

| File | Header |
|---|---|
| `diff/pairs.csv` | `id,unit,target,base_symbol` |
| `diff/ignored.csv` | `id,unit,target,note` |

- **IDs.** Decisions use stable unit and target IDs, and can refer to stale targets. IDs are unique across pairs, ignores and masks.
- **Pairs** must be one-to-one within a unit.
- **Continuation files** are `pairs-N.csv`, `ignored-N.csv` or `masks-N.csv`, with a positive decimal N without a leading zero.

## Listed masks

`diff/masks.csv` rows use `id,image_sha256,unit,location,symbol,offset,size,side,kind,note,patch,confirmed_large`.

| Column | Values |
|---|---|
| `image_sha256` | The original image's SHA-256: 64 lowercase hexadecimal digits. |
| `unit` | A unit ID. Empty applies across units. |
| `location` | `file`, `rva` or `symbol`. |
| `symbol` | A stable symbol ID for `symbol` locations; empty for the others. |
| `offset`, `size` | Unsigned decimal or `0x` hexadecimal. |
| `side` | `target`, `base` or `both`. |
| `kind` | `timestamp`, `debug`, `header-slack`, `compiler-junk`, `unsolved` or `post-link-patch`. |
| `note` | Required. |
| `patch` | A patch record ID for `post-link-patch`; empty for the other kinds. |
| `confirmed_large` | `true` or `false`. Required to be `true` for a mask longer than `confirmation_bytes`. |

The optional `[masks]` table in `diff.toml`:

| Field | Value | Default |
|---|---|---|
| `enabled` | Boolean. | `true` |
| `confirmation_bytes` | Integer, 1 to 67,108,864. | 4,096 |
| `rules` | The [PE rules](#pe-rules) table. | |

- **Stale IDs.** Stale unit, symbol and patch IDs can be saved.
- **Resolution.** The resolver reports unavailable coordinates, missing or ambiguous anchors, out-of-range offsets and missing initialized backing. It never reads COFF section offsets as RVAs and never makes up BSS bytes. Spans that resolve can be compared.
- **Command line.** Single-symbol saved-project comparisons bind the masks to the original image and the actual rebuilt object, and report raw and effective measures separately. Saved-project aggregate reports apply listed masks to effective coverage and scores. `--masks on|off` overrides the saved policy without saving ([masks](diff-command.md#masks)).
- **Desktop.** The applied-draft and saved-snapshot comparisons bind masks too, and show raw and effective measures with a local **Ignore masks** control. The applied-draft window can add, edit and remove listed masks through shared history; the large-range confirmation is asked again when the scope changes ([masks](comparison-workspace.md#masks)).
- **Post-link masks** exclude no bytes without supported patch records.

## Not in the original

`diff/own.csv` lists rebuilt definitions that the original never had, for example code added to the rebuilt project. Rows use `id,object,symbol,note`.

| Column | Values |
|---|---|
| `id` | A decision ID, unique across pairs, ignores, masks and these marks. |
| `object` | `object:` and the object's path inside the objects folder (`rebuilt_root`), with forward slashes. A library member adds `\|` and the member name. Outside the objects folder, the path is absolute. |
| `symbol` | The rebuilt name, exactly as the object defines it. A name can be marked once per object. |
| `note` | Optional text, at most 4,096 bytes, with no control characters. |

`diffzilla mark-not-in-original PROJECT --object OBJECT_KEY --symbol SYMBOL` and `unmark-not-in-original` change the file; a plain path is turned into its key ([mapping commands](cli-mapping.md#mark-not-in-original-and-unmark-not-in-original)). A continuation file is `own-N.csv`, as for the other decision files.

- **Reports that use it.** Image mode, the unit reports (`--all`, `--unit`), linked reports and aggregate package diffs (with `--own-file`, since a package has no project settings).
- **Match.** A mark applies only to a rebuilt-only row whose name the object defines once. The state of other rows does not change, and a mark that matches none of them is unused.
- **Effect.** The report still shows the marked row with the state `not-in-original`. It leaves the rebuilt-only (`base-only`) count and the denominator, and the summary counts it apart: `N rows marked not in the original (diff/own.csv), B bytes (not scored)`. In linked reports, layout findings on other rows do not change.
- **Unused marks.** A report of all units lists each mark that matched no row under `unused_own` and `action_required`, and the text report prints `Unused not-in-original mark ID: object: symbol`. A mark that a renamed or rebuilt object no longer matches is therefore visible.

## PE rules

`[masks.rules]` in `diff.toml` has separate boolean fields, all `false` by default: `coff_timestamp`, `checksum`, `resource_timestamps`, `debug_timestamps`, `debug_data`, `coff_symbols`, `rich_header`, `header_slack`, `section_padding`, `overlay` and `certificates`.

- **`confirmed_large`** is an optional array of unique enabled rule names. It confirms rule unions larger than `masks.confirmation_bytes`.
- **Refused:** unknown names, duplicate confirmations, confirmations of disabled rules, and wrong scalar types.
- **Scope.** Rules apply only to whole-PE linked comparisons ([PE rule masks](linked-comparison.md#pe-rule-masks)).
- **Writers** do not change the unrelated mask policy or build commands.
- **History.** These settings are left out of mapping and export provenance, and are part of Save guards and shared history.

## Build settings

The `[build]` table and each unit's `build_command` are the commands of the build panel ([build commands](build-commands.md#commands)).

| Key | Value |
|---|---|
| `object_command` | **Build one object**: one `cmd.exe` line, at most 32,000 bytes, with [placeholders](build-commands.md#placeholders). |
| `command` | **Build everything**, the same way. |
| `run_in` | The folder the commands run in, relative to the project folder. Empty or missing is the project folder. |
| `timeout_minutes` | A whole number from 1 to 1,440. 30 when missing. |
| `[build.environment]` | `toolchain` (`msvc6`, `msvc5`, `watcom10.6` or `watcom10.5`) and `root`, the install root. Accepted only in `.local/diff.toml`. It is separate from the project's `[toolchain]`. |
| `[units."<id>"] build_command` | **This object only**: used in place of `object_command` when that unit is built. |

```toml
[build]
run_in = "../../.."
object_command = "ws unit ra2 {object_id} --worker diffzilla"
command = "ws build ra2"
timeout_minutes = 30

[units."7c1e5f0a-2b6d-5e1f-9a40-3d2c8b7e6f11"]
build_command = "ws unit ra2 {object_id} --worker diffzilla --debug"
```

- **Two files.** `run_in`, `command` and `object_command` are one group. When `.local/diff.toml` sets `command` or `object_command`, the whole group comes from it and the shared group is not used; a `run_in` alone in `.local/diff.toml` is ignored. `timeout_minutes` and `build_command` follow the usual rule: This machine wins over Shared.
- **Text rules.** The build panel refuses a command with control characters, invisible format characters, line breaks, unknown placeholders or unmatched braces, and says which.
- **Refused settings.** A `[build]` table that cannot be read turns off every build command, so a broken file never runs part of a command.
- **Earlier tables.** `[build.all]` and `[build.unit]`, written by diffzilla 0.4.3 and earlier, are still read: `program`, an `arguments` array and a `directory` relative to the source folder. They are not written again. The build panel offers them as lines, and the first save in **Build commands** removes them ([earlier settings](build-commands.md#earlier-settings)).
- **Machine-local.** Approvals are never stored here. They are in the application settings, outside the project.
- **History.** Build settings take part in Save, Undo and Redo, and are left out of the mapping digest. `object_command`, `timeout_minutes`, `[build.environment]` and `build_command` do not change comparison digests. The service and MCP refuse changes to build settings and to an active command's source root.

## Linked outputs

The optional `[linked]` table stores the default inputs of the linked comparison.

| Field | Also accepted | Value |
|---|---|---|
| `image_path` | `exe` | The linked executable. |
| `map_path` | `map` | The linker map. |
| `inputs_path` | | The objects list. |
| `resource_inputs_path` | | The RES input list. It works without a MAP. |

- **Files.** The table and each of its four fields can be in `diff.toml` (Shared), in `.local/diff.toml` (This machine), or in both. The value for this machine wins. The Settings window writes each path to the file you choose there. **Compare > Set as project default** on the Linked exe page writes all four paths to `.local/diff.toml`.
- **Paths.** Each value present is a forward-slash path that is not empty. A relative path resolves against the project directory and its effective `rebuilt_root`, and parent components are allowed. `diff.toml` accepts only relative paths. `.local/diff.toml` also accepts a full path.
- **Read-only.** These are build outputs to read, not commands or build approval.
- **Writer.** Empty cells are removed.
- **Use.** The desktop app can use these defaults without opening the files. The linked CLI still needs its own executable, MAP and manifest arguments ([linked comparison](linked-comparison.md)).

[Project settings](../manual/project-settings.md) · [Project format reference](project-format.md) · [Documentation index](../index.md)
