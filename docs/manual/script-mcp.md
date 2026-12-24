# Automating with MCP

An MCP client, such as an AI coding agent, can work on a diffzilla project through the optional native service and its MCP adapter. Use it when a client needs long-lived queries, drafts that it edits over many steps, and checks or exports that run in the background. For a small script that runs commands and tests exit statuses, the [command line](script-command-line.md) is simpler. Both follow the same mapping and save rules as the [editor](map-editor.md).

Before you start: you need Python 3.11 or later, and a `diffzilla-service` executable. Tool inputs, errors and limits are in the [MCP reference](../reference/mcp.md).

Automation doesn't make the boundaries it discovers final. Prepare, review, adopt into a draft, check, commit and export as separate steps. The service never runs the original executable and gives the client no shell.

## Set up the adapter

1. Build `diffzilla-service` with the optional service configuration in [Building](../development/building.md). It doesn't need Qt.
2. Create a local Python environment and install the adapter with its pinned MCP SDK, from the repository root:

   ```powershell
   python -m venv .local/mcp-venv
   ```

   ```powershell
   .local/mcp-venv/Scripts/python.exe -m pip install -r mcp/requirements.lock
   ```

   ```powershell
   .local/mcp-venv/Scripts/python.exe -m pip install --no-deps -e mcp
   ```

3. Set `DIFFZILLA_MCP_TOKEN` to a private random token of at least 32 printable ASCII characters without spaces. Don't put the value in command arguments, tracked files or shared logs.

The desktop app and the command line don't need the SDK, and building diffzilla never installs it.

The adapter talks to `diffzilla-service` with newline-delimited JSON-RPC over stdin and stdout. That protocol isn't MCP: the adapter turns it into MCP tools.

## Start the host

Start one host with the service executable and the absolute folders it may use:

```bash
python -m diffzilla_mcp serve --backend "ABSOLUTE_SERVICE_EXE" --project-root "ABSOLUTE_PROJECT_ROOT" --image-root "ABSOLUTE_IMAGE_ROOT" --output-root "ABSOLUTE_OUTPUT_ROOT" --import-root "ABSOLUTE_NAMES_LIST_ROOT" --host 127.0.0.1 --port 8765 --token-env DIFFZILLA_MCP_TOKEN
```

Run it with the interpreter of the environment you installed the adapter in. The command is one line and works in Git Bash or PowerShell.

| Folder option | Lets clients |
|---|---|
| `--project-root` | Open projects in that folder |
| `--image-root` | Read original images in that folder |
| `--output-root` | Write exports in that folder |
| `--import-root` | Read names lists in that folder. Without it, reading a names list is refused. |
| `--object-root` | Read rebuilt objects in that folder. Without it, rebuilt objects can't be read. |

Each request path must be absolute, inside the right folder, and must not pass through a link or reparse point. If a path is refused, fix the path instead of granting a wider folder.

The host and every client or bridge use the same token. The service process that the host starts doesn't inherit it.

## Connect a client

- **HTTP client:** connect to `http://127.0.0.1:8765/mcp` with the token as a bearer token.
- **Client that only speaks stdio:** have it start a bridge to the running host:

  ```bash
  python -m diffzilla_mcp bridge --url http://127.0.0.1:8765/mcp --token-env DIFFZILLA_MCP_TOKEN
  ```

The bridge connects to the host that is already running and doesn't start another service. All clients share one host, and closing a client doesn't stop it.

Each tool is called by its native method name with a `diffzilla_` prefix: `project.open` is `diffzilla_project_open`. This page uses the native names. Two resources describe the tools to the client: `diffzilla://help/workflow` gives the workflow and `diffzilla://schema/tools` the input schemas. `service.capabilities` lists the methods and the limits in force.

## Read a stable view

1. Call `project.open` with a project path and image path inside the allowed folders. Save the project and snapshot handles it returns.
2. Open a saved view with `view.open`.
3. Query it with `catalog.query`, the `inspect.*` and `listing.*` methods, or image reads.

A pinned snapshot gives the same answers while other drafts change.

- **IDs.** Use stable IDs, not display names, for ownership, symbol and reference edits.
- **Addresses.** Addresses are VAs by default. Pass `address_space: "rva"` to give RVAs. Addresses, quantities and generations come back as hexadecimal strings, so no precision is lost.
- **Pages.** Follow the page totals and continuations: the first page may not be the whole result. A catalog page has at most 256 records. A listing continuation works once, and only for the view or draft generation it came from.

## Change a draft and commit it

1. Call `draft.begin` from the saved snapshot you want to change.
2. Read the draft's generation. Send `draft.apply` with that generation and a described group of operations. Save the generation it returns after each successful change.
3. Review the result with draft inspection, Check and preview. Undo and Redo work on whole groups. A group that fails leaves the history unchanged.
4. Commit with `draft.commit` and a new, unique `operation_id`. A confirmed commit uses up the draft and returns the saved digest and receipt.
5. Export the snapshot that the commit returned, not an earlier snapshot or a draft that isn't committed.

Changes to different records can commit from the same base, even records in the same CSV file. Changes that conflict with a record or something it depends on leave the draft as it is and report a conflict. Structural, predicate and side-table changes need an unchanged base, or a rebase. The host never copies old file contents over newer ones to get past these checks.

For large `draft.preview`, `history.list` and `history.get` requests, pass `compact: true`. Commit results give ID counts and digests. After a commit or a service restart, `operation.status` accepts an optional `page` of IDs.

## Add a function that discovery found

1. Call `function.discover` at the entry address.
2. Page through what it found with `function.results`.
3. Review it, then call `draft.promote_function`.

Discovery only reads, and stops at set limits. It doesn't pick detached roots for you, and acknowledging uncertainty doesn't get past layout hazards. Promotion checks the input again and creates one group. The new relocations can lack a target, so review them.

## Import a names list

1. Put the [names list](map-importing.md) CSV file in an allowed import folder.
2. Call `names.plan` with the draft, its generation and the file path. It returns counts, pages of rows and a digest, and doesn't edit the draft.
3. Call `draft.apply_names_list` with the digest as `expected_digest`.

Existing names don't change unless you choose to replace them:

1. In the skipped rows, find the names you want to replace and check `replacement_available`. Long names can be shortened in the paged list. Those rows report `names_truncated`.
2. Pass the one-based CSV `line` numbers in `replace_lines` to `names.plan`.
3. Review `selected_replacements`. It lists the old and proposed names of every selected row, whatever page you are on.
4. Pass the same `replace_lines` and the new digest to `draft.apply_names_list`.

The digest must match the current file, draft and selection. Ticks in the CSV don't approve replacements. If the review doesn't fit in one reply, review fewer lines at a time. If a single replacement doesn't fit, open the import in the mapper.

When the plan reports `needs_confirmation`, few of the list's function addresses are called, stored or exported in the original, so the list may be for another executable. The apply is refused unless `confirm_uncalled_functions` is true. Set it only when the user approves.

## Create modules from your objects

1. Call `module.plan_from_objects` with an allowed objects folder.
2. Review its rows.
3. Call `draft.create_modules` with the plan's digest and, if you want to choose, the `ticked` symbol and relocation IDs. Without `ticked`, an object with no ticked row gets no new module, and `left_alone` says so.

`draft.move_symbol_owner` moves one original symbol to the module of the object that defines it, with the same digest. Each apply is one draft change that you can undo.

## Run checks, scans and exports as jobs

1. Call `job.start`. It pins a saved snapshot and queues the work. A check can run on the metadata alone; a scan or an export needs an image.
2. Call `job.status` for the state and the publication result.
3. Page through `job.results` for diagnostics, or for unit and artifact records.

A scan job changes no draft and nothing on disk. To use its proposals:

1. Create a clean draft from the job's input.
2. Call `job.apply_scan`.
3. Decide the references, check, preview and commit.

If the input changed, scan again.

An export needs a new folder inside an allowed output folder. A whole-project export can finish with exported, blocked and empty units, so look at each one. After a restart, or when a start reply was lost, find the job and its saved result with `job.list`. Don't start the export again only because its reply was lost. Interrupted jobs don't resume by themselves, and an output folder that exists doesn't prove the export succeeded.

## Recover a lost reply

Don't retry a request that changes state with a new identity automatically.

- **Lost commit reply.** Call `operation.status` with the original operation ID. Sending the same ID with the same request returns its recorded result; changing the request under that ID is refused. If the result of a commit is unknown, the service stops further commits, while pinned reads still work. To settle it, the service checks the saved project, the receipt and its own record of the commit's return. A receipt with matching contents alone doesn't prove that this request ran.
- **Lost discovery reply.** Use `function.list`.
- **Lost promotion or apply reply.** Read the draft's info and history.

Preparation and adoption don't have the retry guarantee that commits have. Their handles survive a client disconnecting, but not a host restart, and they aren't dropped silently. A timeout, or a cancellation request, doesn't prove that a change the service accepted was rolled back.

## Close what you opened

Close views, snapshots, drafts, function handles and finished jobs when you no longer need them. Closing a finished job frees its stored state. It doesn't delete what it published.

Cancelling a job before it publishes removes its private working files. Once publication has started, the status reports what really happened: completed, or uncertain. Deadlines and budgets are cooperative: they don't kill a process at once or cap its memory precisely.

[Transactions](../development/transactions.md) explains how the service publishes changes.

[Working from the command line](script-command-line.md) · [MCP reference](../reference/mcp.md) · [Documentation index](../index.md)
