# MCP jobs reference

This page lists the MCP job tools: the kinds of analysis and artifact job, their inputs, outputs, cancellation and limits, and guarded receipt reversal. The service, values and the tool catalog are in the [MCP reference](mcp.md), and the steps are in the [MCP guide](../manual/script-mcp.md).

## Starting a job

`job.start` queues one operation on a saved snapshot. The job manager takes the immutable mapping, the verified image and the project coordinator together, so releasing the client's snapshot or closing another alias does not change a running job. Commit draft changes before you start a job. The job tools do not need MCP Tasks.

| Kind | Inputs besides `kind` and `snapshot` | Result |
|---|---|---|
| `check` | Optional `module_id` | Paged native diagnostics |
| `scan` | `scope`: one of `module_id`, `contribution_id`, or `start` and `end` with optional `address_space` | Proposal summary and paged reference rows; no draft or disk edits |
| `export` | New `output` directory; optional `module_id`, `rebuilt` path and export options | Export identity, the exported, blocked and empty outcome of each unit, and artifacts |
| `repack` | New `output` directory | Repartitioned native metadata, without image or history copies |
| `diff` | Optional `unit_id`, `symbol_id`, `rebuilt` and `row_limit`, and the options below | Native diff report rows: one `diff_summary`, then `diff_unit` and `diff_symbol` rows |

- **Image.** A check can run on metadata only. Scans, exports and diffs need an attached image.
- **Status.** `job.start`, `job.status` and `job.cancel` return the job handle, the pinned input digest, the state, the phase, completed and total work when known, the publication state, the cancellation flag and a compact summary. These are service progress values, not package contents or a promised percentage. See [Outcome states](mcp.md#outcome-states).
- **Results.** `job.results` pages `{kind,value}` rows, at most 256 per page. Export-unit rows include diagnostic counts; native validation diagnostics are separate result rows.

## Diff jobs

A `diff` job runs the native unit comparison on the saved snapshot and attached image. It produces the same report as `diffzilla diff PROJECT --image EXE --all|--unit ID --rebuilt-root DIR --format json`, and writes nothing outside the private job state. The service and MCP cannot build objects; build them first.

| `diff` input | Meaning |
|---|---|
| `unit_id` | Optional. A comparison unit or a module, as `--unit` takes. Without it, the report is the `--all` report. |
| `symbol_id` | Requires `unit_id`. Returns only that symbol's row, so you can read one symbol's rows without paging through the unit. |
| `rebuilt` | Object directory, inside the object roots. Each unit's object is read once when the job starts, at its `object_path` under this directory, and compared from the bytes read. Without `rebuilt`, every unit reports its object as missing: the job never reads the build paths configured in the project. |
| `row_limit` | 0 to 4,096. Includes up to that many comparison rows (instructions or data cells) in each symbol row. The default 0 gives scores without rows. |
| `data_mode` | `hex`, `words`, `strings` or `typed`. With `symbol_id` and a positive `row_limit`, adds a `data_view` object to a data symbol's row. |
| `string_encoding` | `ascii`, `windows-1252`, `shift-jis` or `utf-16le`, for `data_view`. |
| `word_size` | 1, 2 or 4, for `data_view`. |
| `fixes` | With `symbol_id`, `true` adds one `diff_fixes` row. |

- **Row values.** Each row value is the native report object for that row. `diff_summary` has the report totals without the `units` and `symbols` arrays.
- **`unified`.** With `symbol_id` and a positive `row_limit`, the symbol row's `unified` string has the same rows as a unified diff, as `diffzilla diff --format unified` prints them.
- **`data_view`** is the same view as the Data tab of the comparison window, with its own `row_count`, `rows_complete` and annotations. A code symbol has no data view.
- **`causes`.** Each comparison row's `causes` explain why it differs.
- **`diff_fixes`** lists the mapping fixes that apply to the symbol. They come from the same reviews as the previews of the `record-sizes`, `literal-names`, `generated-roles` and `align` commands, limited to the unit's module. A review that cannot run for the project, such as record sizes without an `msvc5` or `msvc6` toolchain, is listed under `unavailable` with its reason. The job applies nothing: apply a fix with the edit tools or the listed command.

| Fix field | Meaning |
|---|---|
| `kind` | The kind of fix |
| `status` | The proposal's status |
| `safety` | `verified`, `suggested` or `heuristic` |
| `bulk_safe` | Whether the fix can be applied in bulk |
| `command` | The CLI command that reviews and applies it |
| Other fields | The proposal's own fields |

## Export options

`job.start` for `export` accepts `options`:

| Option | Meaning |
|---|---|
| `mode` | `physical` or `unfolded`. The default mode uses the configured emissions. |
| `comparison_units` | Comparison unit IDs, at most 256 |
| `emissions` | Emission IDs, at most 256 |
| `object_bytes` | Can only lower the native 64 MiB per-object limit |
| `staging_bytes` | Can only lower the native 512 MiB staging limit |

Options and translation-unit identities survive job journal recovery. Result and journal capacity is checked against private staging before the export is published.

## Scan adoption

A scan runs on its own copy. To adopt its proposals, begin a clean draft from the job's input and call `job.apply_scan` with that draft's generation and a description. The service guards the whole input state, applies one history group, and preserves saved accepted, rejected and manual records under the native analyzer rules. A changed input needs a new scan. Applying results never publishes; inspect, check, decide and preview the draft, then commit as usual.

## Outputs and cancellation

- **Outputs** must be new destinations inside the configured output roots, and are reserved across queued and running jobs.
- **Export results.** A named-module export still refuses when its native gate fails. A whole-project export completes with blocked and empty units beside the exported ones. Repeated exports of the same snapshot, image and pairing produce the same native package bytes. Package contents include no job IDs.
- **`rebuilt` for exports** is an object file for a named module, or an object-root directory for all modules. The allowed directories are the `--object-root` options of the backend.
- **Cancellation** is cooperative, in the native contribution, record, instruction and staging loops. Monolithic emission, hashing and some file operations finishes before the next checkpoint. Before publication starts, cancelling removes private staging. Once publication starts, the manager reports the real outcome, completed or uncertain, and never calls a published destination cancelled.
- **Closing a client** does not cancel its jobs.
- **`job.close`** releases a terminal job's stored results and local journal to free capacity. It never deletes published artifacts. A closed job cannot be found after a restart.
- **Job IDs** are generated by the service and are not commit operation IDs.
- **After a restart or a lost start reply,** use `job.list` with a project handle to find recorded outcomes. Do not repeat a new-destination operation automatically. Job journals are local service state that is not part of the project. Interrupted work is not resumed automatically, and an artifact does not count as successful only because its destination exists.

## Job limits

| Job limit | Default | Startup option |
|---|---|---|
| Job workers | 2 | `--job-workers` |
| Queued jobs | 32 | `--job-queue` |
| Retained jobs | 128 | `--job-retained` |
| Result rows per job | 65,536 | `--job-result-rows` |
| Result data per job | 16 MiB | `--job-result-bytes` |
| Rebuilt inputs read, in total | 64 MiB | None |
| Artifact verification read per file | 128 MiB | None |

The capabilities report the effective values. A verification-limit failure after publication reports an unknown artifact outcome; it does not erase the output or claim a cancellation. Result limits do not limit every temporary allocation in the whole-project exporter. Running out of a budget is reported as an error; results are never cut short without notice.

## Guarded receipt reversal

`history.reverse` takes `project`, `receipt_id` and `description`. It prepares a sealed reversal draft only when the refreshed native state matches that receipt's after-state. It builds the native reverse changeset without writing to disk and records the before and after file bytes. Preview, check, commit and discard use the usual draft and operation-outcome tools. This is not a selective undo through another agent's later commits; the native full-state publication fence still decides.

[MCP reference](mcp.md) · [MCP review tools](mcp-reviews.md) · [Documentation index](../index.md)
