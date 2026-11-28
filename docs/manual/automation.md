# Automating a mapping workflow

Use the optional native service and MCP adapter when a client needs long-lived queries, editable drafts and background checks or exports. For a small script that invokes commands and checks exit statuses, the [CLI](command-line.md) is simpler. Both use the same native mapping and transaction rules as the [editor](editor.md).

Automation does not make discovered boundaries authoritative. Keep preparation, review, draft adoption, Check, commit and export as separate steps. The service never runs the original executable or exposes an arbitrary shell.

## Connect to a local host

Build `diffzilla-service` with the optional service configuration in [Building](../development/building.md). Qt is not required. The native process uses newline-delimited JSON-RPC on stdin/stdout; that subprocess protocol is not itself MCP.

The optional Python adapter requires Python 3.10+ and its pinned official MCP SDK. Follow [MCP setup](../reference/mcp.md) for the local environment and full command syntax. Native CLI/GUI use does not require this SDK, and builds never install it automatically.

Start one adapter host with an explicit backend and allowed absolute roots. This example assumes the adapter is installed in the Python environment you selected:

```bash
python -m diffzilla_mcp serve --backend "ABSOLUTE_SERVICE_EXE" --project-root "ABSOLUTE_PROJECT_ROOT" --image-root "ABSOLUTE_IMAGE_ROOT" --output-root "ABSOLUTE_OUTPUT_ROOT" --import-root "ABSOLUTE_NAMES_LIST_ROOT" --host 127.0.0.1 --port 8765 --token-env DIFFZILLA_MCP_TOKEN
```

Set `DIFFZILLA_MCP_TOKEN` privately before launch: at least 32 printable ASCII characters without spaces. Keep the value out of command arguments, tracked files and shared logs. The host and each client/bridge use the same credential; the native child does not inherit it. The command is one line, usable in Git Bash or PowerShell with the chosen interpreter on PATH.

HTTP clients connect to `http://127.0.0.1:8765/mcp` with that bearer token. A stdio-only client starts a bridge to the existing host:

```bash
python -m diffzilla_mcp bridge --url http://127.0.0.1:8765/mcp --token-env DIFFZILLA_MCP_TOKEN
```

The bridge does not launch another backend. Clients share one host; closing a client does not stop it. Reading a names list is denied unless an `--import-root` is configured. Optional rebuilt-object reads need explicit `--object-root` directories. Request paths must be absolute, within the appropriate roots and free of forbidden link/reparse traversal. Do not grant broad roots merely to avoid resolving a path error.

## Read a stable view

Call `project.open` with allowed project/image paths. Keep the project and snapshot handles it returns. Open a saved view with `view.open`, then use `catalog.query`, `inspect.*`, `listing.*` or image reads within that context. A pinned snapshot provides an immutable read while other drafts change.

Methods below use native names; MCP tools have the `diffzilla_` prefix, such as `diffzilla_project_open`. The authenticated resources `diffzilla://help/workflow` and `diffzilla://schema/tools` provide the implemented workflow and closed tool schemas. `service.capabilities` reports methods and effective limits.

Use stable IDs rather than display names for ownership, symbol and reference edits. The default address space is VA; pass `address_space: "rva"` for RVA values. Addresses, quantities and generations are returned as lossless hexadecimal strings. Follow page totals and continuations rather than assuming the first page is the full result. Catalog pages cap at 256 records. Listing continuations are single-use and tied to their view/draft generation.

## Change a draft and publish deliberately

1. Call `draft.begin` from the intended saved snapshot.
2. Inspect its generation. Send `draft.apply` with that expected generation and a described operation group. Save the returned generation after each successful mutation.
3. Use draft inspection, Check and preview to review the result. Undo/Redo operate on groups; failed groups leave history unchanged.
4. Commit with `draft.commit` and a unique `operation_id`. A confirmed publication consumes that draft and returns the saved digest and receipt.
5. Export the returned saved snapshot, not an earlier snapshot or uncommitted draft.

Independent changes to different semantic records may commit from the same base, including records in one CSV shard. Conflicting record/dependency changes preserve the draft and report a conflict. Structural, predicate and auxiliary-table changes need an unchanged base or explicit rebase. The host never transplants stale file blobs to evade those checks.

For an inferred new function, use `function.discover`, page its evidence with `function.results`, then explicitly review `draft.promote_function`. Discovery is read-only bounded evidence. Detached roots are not selected automatically; uncertainty acknowledgment does not bypass layout hazards. Promotion rechecks the captured input and creates one group, leaving new references unresolved.

To name addresses from a [names list](importing.md), put the CSV file in an allowed import folder and call `names.plan` with the draft, its generation and the file path. It returns counts, paged results and a digest without editing the draft. Apply with `draft.apply_names_list` and that digest as `expected_digest`.

Existing names stay unchanged by default. To replace specific names, find them in the skipped rows and check `replacement_available`. The paged list can shorten long names; those rows report `names_truncated`. Pass the chosen one-based CSV `line` values in `replace_lines` to `names.plan`. Review `selected_replacements`, which lists the exact old and proposed names for all selected rows, independently of paging. Then pass the same `replace_lines` and the new digest to `draft.apply_names_list`. The digest must match the current file, draft and selection. CSV ticks do not approve replacements. If the exact review does not fit in a reply, review fewer lines at a time. Open the import in the mapper if a single replacement does not fit.

When the plan reports `needs_confirmation`, few function addresses in the list are called, stored or exported in the original. The list may be for another executable. The apply is refused unless `confirm_uncalled_functions` is true; set it only with the user's approval.

To create modules from your objects, call `module.plan_from_objects` with an allowed objects folder, review its rows, then call `draft.create_modules` with the plan's digest and, optionally, the `ticked` symbol and relocation IDs. `draft.move_symbol_owner` moves one original symbol to the module of the object that defines it, using the same digest. Each apply is one undoable draft change.

Use `compact:true` for large `draft.preview`, `history.list` and `history.get` requests. Publication outcomes use compact ID counts/digests; `operation.status` accepts an optional ID `page` after commit or backend restart.

## Recover a lost reply

Do not automatically retry stateful requests with new identities.

After a lost commit reply, use `operation.status` with the original operation ID. Repeating the same ID and canonical request returns its recorded outcome; changing the request under that ID is refused. An unknown publication outcome freezes further publication while pinned reads remain available. Reconciliation checks native state, receipt and the service's publication-return evidence; a matching content-derived receipt alone does not prove that this request ran.

Transient preparation and adoption have no commit-style retry guarantee. Recover lost discovery replies with `function.list`, and lost promotion/apply replies by inspecting draft info/history. These handles survive client disconnect, but not host restart, and are not silently evicted. A timeout or cooperative cancellation request is not proof that an admitted mutation rolled back.

## Run checks, scans and exports as jobs

`job.start` pins a saved snapshot and queues work. Checks may be metadata-only; scans and exports require an image. Use `job.status` for state and publication outcome and page `job.results` for diagnostics or unit/artifact records.

A scan job changes no draft or disk metadata. Create a clean draft from its input and explicitly adopt with `job.apply_scan`, then decide references, Check, preview and commit. Changed input requires another scan.

Export needs a new allowed output directory. A whole-project export can finish with exported, blocked and empty units; inspect them individually. Recover lost start replies or saved outcomes after restart with `job.list`; do not repeat a new-destination operation just because its reply was lost. Interrupted jobs are not automatically resumed, and a directory's existence alone does not establish success.

Close unused views, snapshots, drafts, function handles and terminal jobs. Closing a terminal job releases stored state, not published artifacts. Cancellation before publication removes private staging; after publication starts, status reports the actual completed or uncertain outcome. Cooperative deadlines and budgets are not hard-kill or exact process-memory guarantees.

The [MCP reference](../reference/mcp.md) owns exact schemas, errors and limits; [Transactions](../development/transactions.md) explains native publication. Return to the [documentation index](../index.md).
