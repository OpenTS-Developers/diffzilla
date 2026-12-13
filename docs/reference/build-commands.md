# Build commands reference

This page states the rules of the build panel in the comparison workspace and of the commands that prepare compile records for it. For the steps, see [Building from the comparison workspace](../manual/build-from-workspace.md). Command syntax and options are in the [CLI reference](cli.md).

## Build panel controls

| Control | Where | What it does |
|---|---|---|
| **Build > Build panel…** | Comparison workspace | Shows the build panel dock. |
| **Build**, **Build > Build now**, **F7** | Workspace header, **Build** menu | Runs the approved command. With no approved command, opens the build panel. A reviewed shared command that does not match the open object is shown for review first. |
| **Build** | Build panel | Runs the selected command; asks for review or approval first when needed. |
| **Cancel** | Build panel | Stops the running command and the processes it started. |
| **Build when a source file changes** | Build panel | Turns the [source-change trigger](#source-change-trigger) on. Off each time the panel opens; available only for an approved command. |
| **Settings…** | Build panel | Opens **File > Settings…**, where **Build** has the **Command** and **Run in** fields. |
| Command selector | **Advanced** | **Command line**, **Project command** or **Object command** ([command modes](#command-modes)). |
| **Configure…** | **Advanced** | Opens the **Review build command** dialog for the local command of the selected mode. For a reviewed shared command, it reviews the shared command again for the open object. |
| **Revoke approval** | **Advanced** | See [approval](#approval). |
| **Shared commands…** | **Advanced** | Opens the **Shared commands** dialog ([shared commands](#shared-commands)). |
| **Review full project build…**, **Review object command…** | **Advanced** | Resolves the shared **Build all** or **Build one object** command for local review. |
| **Choose object…** | **Advanced** | Chooses the current-project object for object-dependent commands. |
| **Output**, **Issues** | Build panel tabs | See [build output and Issues](#build-output-and-issues). |

The panel opens by itself when a build fails while the dock is hidden.

### Review build command dialog

| Control | What it does |
|---|---|
| **Program** | The absolute path of the program. A script needs its interpreter as the program. |
| **Run in** | The absolute working directory. |
| Arguments | A JSON array of strings. Each string is one argument. Spaces inside a string are part of that argument. `""` is an empty argument. Placeholders are not replaced here: a program, **Run in** or argument that contains `{object_id}`, `{unit}`, `{object_name}`, `{unit_name}`, `{source}` or `{object}` is refused, and **Build** refuses a saved command that contains one. |
| **Import compilation database…** | Fills the command from a compile record ([compile record import](#compile-record-import)). |
| **Environment** | Expands the environment controls ([environment](#environment)). |
| **Technical details** | Expands the preview of the command that is launched. |
| **Validate object paths** | Object command only: resolves and shows the source file, object file, program and working directory. |
| **Save without running** | Saves the command without approving it. Pressing Enter in a command field does the same. |
| **Approve and run** | Records approval on this machine and starts the command. |

### Review the command dialog

The first build of a **Command line** command opens **Review the command**. It shows where the command comes from, the **Command**, the resolved **Run in** folder, the **Launched command line** and a warning that a build runs files in **Run in**, including makefiles and batch files. **Run** approves and starts it; **Cancel** and Enter close the dialog without running.

| Origin shown | Meaning |
|---|---|
| **Shared settings** | The command comes from the project's shared settings. |
| **This machine's settings (.local/diff.toml)** | The command comes from this machine's settings. |
| **Shared and This machine settings** | Both sources gave the command. |
| **Entered in this window; review is required** | The command was typed in the build panel. |
| **First seen with unsaved project changes** | The command came from project changes that are not saved yet. |
| **The program changed since you approved it** | The program file differs from the one approved. |

## Command modes

| Mode | Command | How it runs |
|---|---|---|
| **Command line** | **Command** and **Run in** under **Build** in Settings | Through the system `cmd.exe`, with [placeholders](#command-line-placeholders) replaced for the open object. |
| **Project command** | The local project command from **Configure…**, or a shared **Build all** or **Build one object** command after review | As a program with an argument list. |
| **Object command** | A local command saved for one current-project object | As a program with an argument list. |

### Command line placeholders

- **Placeholders.** **Command** accepts the placeholders of [shared commands](#shared-commands), with the same `{{` and `}}` escapes. A brace that is not part of a placeholder or an escape is refused, as is an unknown placeholder.
- **When.** They are replaced for the object open on the **Object** or **Symbol** page, or the object chosen with **Choose object…**, at each build. The panel shows the replaced command below **Run in**.
- **Paths.** `{source}` and `{object}` are absolute paths, resolved from the source and objects folders without reading the disk.
- **Refused values.** A value that contains `"`, `%`, `!`, `^`, `&`, `|`, `<`, `>`, `(`, `)` or a control character is refused, and the message gives the placeholder and the character. Spaces are allowed; quote a placeholder whose value can contain them.
- **No object.** A command that uses a placeholder does not run with no object open.
- **Approval** covers the launched command line, so a command from a settings file asks again when it runs for another object.

The build panel does not choose a compiler, generate a makefile, add compiler options or change link order. Build commands run only through the desktop workspace. The service and MCP have no build operation.

## Environment

- **Inheritance.** By default the command inherits the environment that diffzilla was started with. Clearing **Inherit the environment used to start diffzilla** turns inheritance off.
- **Overrides.** Local overrides are `[name, value]` pairs. `null` removes a variable; an empty string sets an empty variable.
- **Environment line.** The dialog always shows which environment the command gets.
- **Derive toolchain environment** adds the variables of the selected [toolchain profile](#toolchain-profiles) to the overrides and replaces overrides with the same names. It lists every derived directory that does not exist. The inherited part of `PATH`, `INCLUDE` and `LIB` comes from the environment the command would inherit, or from the frozen environment when inheritance is off. It does not run anything.
- **Run setup script** runs the script once through `cmd`, over the environment the command would get. The variables the script set or removed are added to the overrides; overrides with the same names are replaced. The result is saved with the local command, together with the script's SHA-256. If the script changes later, **Build** refuses to start and says so; the review offers the same script for another run. The script field accepts a `.bat` or `.cmd` file.
- **Freeze effective environment** saves the selected inheritance and overrides as one complete local list, shown in the preview. Later builds use that list plus any newer overrides, whatever shell starts diffzilla. Turning inheritance back on discards the list. Freezing does not approve or run a command. An object command requires a frozen environment before its paths can be validated.
- **Storage.** Environment values, setup-script results and frozen lists are saved only with the local command settings, never in the project.

Every environment change requires approval before the command runs.

## Toolchain profiles

The install root must be an absolute path. Derivation refuses a root that does not contain the profile's compiler.

| Profile | Install root | Compiler checked | Variables set | Added before inherited `PATH`, `INCLUDE`, `LIB` | Removed |
|---|---|---|---|---|---|
| `msvc6` | Folder with `Common` and `VC98`, for example `C:\Program Files\Microsoft Visual Studio` | `VC98\BIN\CL.EXE` | `MSDevDir` and `DevEnvDir` = `Common\msdev98`; `MSVCDir` = `VC98` | `PATH`: `Common\msdev98\BIN`, `VC98\BIN`, `Common\TOOLS\WINNT`, `Common\TOOLS`. `INCLUDE`: `VC98\ATL\INCLUDE`, `VC98\INCLUDE`, `VC98\MFC\INCLUDE`. `LIB`: `VC98\LIB`, `VC98\MFC\LIB` | `VcOsDir`, `VSCommonDir` |
| `msvc5` | The `DEVSTUDIO` folder with `SharedIDE` and `VC`, for example `C:\Program Files\DevStudio` | `VC\BIN\CL.EXE` | `MSDevDir` = `SharedIDE`; `MSVCDir` = `VC` | `PATH`: `SharedIDE\BIN`, `VC\BIN`. `INCLUDE`: `VC\INCLUDE`, `VC\MFC\INCLUDE`, `VC\ATL\INCLUDE`. `LIB`: `VC\LIB`, `VC\MFC\LIB` | None |

The `msvc6` values follow the VC6 `VCVARS32.BAT`. The `msvc5` values come from the VS97 install layout and have not been checked against a VC5 setup script; review them before use. `diffzilla toolchain-env` prints the same values ([CLI reference](cli.md)).

## Approval

- **What is approved.** Approval covers the final program, arguments, working directory and environment. For an object command it also covers the object and its resolved paths. For a shared command it also covers the shared definition, the source and objects folders and the object paths it uses.
- **Where it is saved.** Approvals, local commands, environment values, frozen lists and path bindings are saved in local application settings, outside the mapping project. Saving them does not change mapper history or project files.
- **Machine binding.** A saved approval is bound to this machine and user profile. Without a stable machine identity, approval lasts only for the current application session.
- **Loading a project** never starts a command, never searches `PATH` and never runs a program.

| Change | Approval |
|---|---|
| Program, arguments, working directory or environment | Required again |
| The program file changes after approval | Required again (**The program changed since you approved it**) |
| A directory or program link resolves elsewhere before launch | Required again |
| Shared command definition, source or objects folder, or object paths it uses | Required again |
| Another object, or the project command instead of an object command | Not reusable; each has its own approval |
| A **Command line** command with a placeholder runs for another object | Required again for a command from a settings file |
| Mapping edits that do not change build inputs | Unchanged |
| Masks or display preferences | Unchanged |
| A shared approval saved before path checks existed | One new review to save the paths |

**Revoke approval** cancels the application's builds for the project and clears every saved approval for that project, including other object commands. It is available while an older build runs, and works from any build panel. Object commands, environment lists and path bindings are not deleted.

- **Running builds** continue with the command and log they were reviewed with. Saving a replacement command does not stop them; the replacement needs its own approval.
- **Waiting builds.** A build that has not started is cancelled when its approval becomes invalid, when its command changes while it waits for output readers, or when you choose another object.

## Object commands

- **Object path.** An object command requires a path set for the object or a configured **Objects folder**. An export filename alone does not identify a build output.
- **Validation.** **Validate object paths** must succeed before **Save without running** and **Approve and run** are enabled. Configure validates the paths again on each review.
- **Before launch.** After output readers stop, a worker checks the object's inputs and resolved paths again.
- **Editor work.** Temporary editor work pauses a waiting launch until the view it read is stable.
- **Object selection.** Changing objects loads that object's saved command without running it. A running build finishes, and the panel then loads the newly chosen object.

## Shared commands

The project stores the **Build all** and **Build one object** commands in `[build.all]` and `[build.unit]` ([shared build proposals](diff-settings.md#shared-build-proposals) gives the format and limits).

| Placeholder on screen | Alias | Expands to |
|---|---|---|
| `{object_id}` | `{unit}` | The object's stable ID |
| `{object_name}` | `{unit_name}` | The object's name |
| `{source}` | | The absolute source path |
| `{object}` | | The absolute object path |
| `{{`, `}}` | | One literal brace |

- **Expansion** works inside each argument. It does not split arguments, add options or reorder them.
- **Paths.** Shared paths use forward slashes and can use `..`. The source and objects folders are relative to the project directory. A command's directory is relative to the source folder. Per-object source paths are relative to the source folder; per-object object paths are relative to the objects folder.
- **Editing.** **Apply** changes the open project and shares the mapper's Undo and Redo history. **File > Save** writes it. Applying never builds or approves.
- **Object choice.** Object-dependent commands use the mapped symbol or emission by default. **Choose object…** accepts a stable ID or a unique name from the current project and needs no original image, target symbol or rebuilt object. A module with several translation units requires a chosen unit. The label shows the chosen stable ID. The choice works while a saved target or package is shown, but always selects from the current project. Package targets have no build unit, and no command is inferred from an artifact.
- **Bare program names** require an absolute path on this machine during review.
- **Another object.** A reviewed command is tied to the object it was reviewed for. When another object is open, **Build** fills in the placeholders for that object and opens the review; approving it runs it. With no object open, the panel shows the command as written. **Configure…** on a reviewed shared command reviews it again in the same way.
- **Local changes.** Changes made in the review are local. The panel labels the reviewed command's source.
- **Command line and service.** No `diffzilla` command adds, changes or removes a shared build command. The service and MCP refuse changes to command definitions and to an active command's source root, with the error `build commands can only be changed in the local GUI`.

## Compile record import

- **Records.** A `compile_commands.json` record can give an `arguments` array or a `command` string. The file can be up to 8 MiB.
- **Splitting.** A `command` string is split the way a Windows program splits its own command line (Microsoft C runtime rules), without a shell. The preview shows the decoded arguments.
- **Records that cannot be selected.** A `command` string with `&`, `|`, `<`, `>` or `^` outside quotes, a doubled quote inside quotes, or a response file is shown but cannot be selected.
- **Response files.** A record that uses a response file cannot be saved or approved. The panel refuses saved commands that replay response files read during recording. Use the expanded records from `record-log` instead.
- **Environment.** The database does not record the compiler environment.
- **Filters.** By source, by declared output and by option text.
- **Matching.** With a current-project object selected, the picker shows its resolved source and object paths and compares each record's declared paths with them. **Only matching object paths** is offered only when the comparison is complete. A source-only match or an unavailable path leaves the full list.
- **Repeated records** are listed separately, including records with the same source and output. A path match does not prove which configuration produced an earlier object.
- **Uncertain paths.** Windows paths whose meaning depends on the order of link and parent resolution, and case aliases of files not built yet, are reported as uncertain.
- **Background work.** The database is read and matched on a worker. Cancelling the loading dialog stops the import.
- **Authority.** Choosing a record grants nothing. It is an editable proposal, not a reproduction of a recorded build environment.

## Source-change trigger

| Mode | Watches | Runs |
|---|---|---|
| Object command | The selected object's source and the headers it may include | That object's command |
| Project command | Every unit with a `source_path` in the diff settings, and their headers | The project command |

- **Header search.** Quoted names are searched beside the including file and beside the source, then in the `/I` directories, then in `INCLUDE` unless `/X` is given. An object command uses its own arguments. A project command has no per-unit options, so the search uses the source directories, `INCLUDE` and then the source root.
- **Scan.** The scan runs on a worker. Lines inside `#if` blocks and block comments count. The status reports the number of files and directories watched. Places where a new header would shadow the one in use are watched too.
- **Debounce.** Changes are collected until the directories have been quiet for 750 ms. The output starts with the file that triggered the build.
- **Ignored files.** Other files in the watched directories, including objects and PDBs that the build writes, start nothing.
- **During a build.** A change waits, and the command runs again after the build exits. The includes are scanned again after each build.
- **Precompiled headers.** When a PCH input changes for an object that uses `/Yu`, an object command asks for a full build instead. A project command runs.
- **Macro includes.** An `#include` that uses a macro makes some inputs unknown, and the status says so. A changed C or C++ file that no unit reads still runs the command, with a note in the output.
- **Lost notifications** run the command once.
- **Stops** when the command, the unit, its paths or its approval change, when unit source paths or the source root in the diff settings change, and when approval is revoked. Other mapping edits do not stop it. A change made while the mapping is busy runs after the mapping settles.
- **Limits.** At most 256 directories. Links and other aliases are not resolved.

## Build output and Issues

- **Output** shows stdout and stderr in one view that is updated every 40 ms. Long output does not fail the command.
- **Output limits.** The view shows the most recent output: at most 196,608 characters (192 × 1,024) and 4,000 lines. Older text is removed from the top. Output that arrives between two updates is limited to 256 KiB and 256 pipe reads. The oldest bytes over that limit are dropped, and the view shows `[display omitted N bytes]` in their place. When output was dropped or removed, the status ends with **Output view omitted N bytes and trimmed M characters.**
- **Result.** Exit code 0 is success. Other exit codes and timeouts are shown as failures. Status texts include **Build succeeded.**, **Build failed.**, **Build cancelled.** and **Build timed out.**
- **Timeout.** From 1 minute to 24 hours, set in minutes.
- **Issues** recognizes MSVC source errors, warnings and notes, and compiler and linker diagnostics. It lists at most 256 records and 512 KiB of diagnostic text; the oldest records are removed first. Lines over 16,384 characters are not parsed. When pipe data is omitted, incomplete lines are discarded instead of joined. After any of these, the summary above the list adds **N events were omitted. See Output.** Unrecognized messages are left in **Output**. A failed build with no recognized message gets one error row with the build status.
- **Source preview.** Enter or a double-click on a source row opens a read-only preview (**Current source -** file name) at the reported line. It reads at most 2 MiB on a worker and accepts ordinary source files only. Missing files, unsupported paths and lines beyond the end of the current file get an explanation. Reported columns are shown; navigation selects the line. The preview does not use a shell or file associations.
- **Paths.** Relative paths are resolved from that run's top-level working directory. Directories used by nested compiler commands are not inferred.
- **Rebuilt object during a build.** Comparisons go on using the rebuilt object read before the build; the **Symbol** page labels it as the previous rebuilt input. Refresh and focus events do not reopen build outputs until the command exits. [After a build](#after-a-build) states what is read then.
- **Closing.** Closing the comparison workspace stops its build. Closing only the build dock hides the panel and does not cancel the command.

## After a build

When the last running build in the desktop app exits, each page reads the build outputs again. No refresh from the user is needed, and **Refresh after mapping edits** does not affect it. New reads start while diffzilla is the active application; otherwise they start when it becomes active again.

| Page | After the build exits | While another application is active |
|---|---|---|
| **Symbol** | Reads the open object again and compares it. A page that is hidden in the workspace reads when it is shown. | The status reads **The build ended. This refreshes when you come back to diffzilla.** |
| **Project**, **View > Automatically refresh only the open object** off | The status reads **Build finished; refreshing inputs.** and the whole project is compared again, once the page has been opened in the workspace. | The comparison waits. |
| **Project**, **View > Automatically refresh only the open object** on | Compares the open object. With no open object, nothing is compared. Project totals and coverage wait for **Compare everything**. | The comparison waits. |
| **Linked exe** | The status reads **Build finished; refresh pending.** and the linked comparison runs again while the page is showing; otherwise it runs when the page is opened. The open-object option does not apply. | The comparison waits. |
| Mapper match scores | Not refreshed by a build. A refresh that was requested during the build starts when the build exits. | The refresh waits. |

- **Failed build.** The build panel is shown. Until a new comparison replaces them, the workspace labels the scores it had before the build with **These scores are from before the failed build.** A failed build's partial outputs are marked stale with their read error.
- **Source-change builds** follow the same rules. The build starts while the editor is the active application, and the pages read its outputs when diffzilla is active again.
- **Options.** [When results refresh](comparison-workspace.md#when-results-refresh) lists the refresh options and their defaults.

## Build coordination

- **Waiting for readers.** Each build first waits for diff output readers to stop.
- **Type builds.** Manual builds take part in the same machine-local coordination as isolated type builds. Jobs for different projects can run together. Jobs that use the same project or working directory run one at a time; the panel reports **Another build is using this project or the folder under Run in.** A held type-build reservation prevents a new manual build from starting. **Build > Build types…** on the **Symbol** page starts a type build ([Comparing data](../manual/compare-data.md)); the command is [`type-build`](diff-command.md).
- **Output dependencies** between builds in different directories are not coordinated.

## Developer Studio import

`msdev-import` reads compile commands from a VC5 or VC6 `.dsp` project or its exported `.mak` file. It reads one configuration and runs no build. `--compile-commands NEW_FILE` writes a new compile database; `--format json` also lists the declared configurations and the skipped sources.

- **Configuration choice.** Give the full configuration name, for example `"Project - Win32 Release"`. Case is ignored. Without `--configuration`, the importer uses the file's `CFG=` default. If that default is absent or not declared, the importer reports that it selected the first declared configuration. An unknown configuration given with `--configuration` is an error.
- **`.dsp` options.** The configuration's `# ADD CPP` gives the project options. Source options replace matching option families in place. New families go before a trailing `/FD` or `/c`. `/D`, `/U`, `/I` and `/FI` add entries. `# SUBTRACT CPP` removes options.
- **`.dsp` paths.** The importer adds the standard intermediate paths for a bare `/FR` or `/Fr`, `/Fo` and `/Fd`. It adds `/Fp` only when a precompiled-header option is present and `/Fp` is missing.
- **`.dsp` skipped sources.** Excluded sources, custom build steps and resource compiler steps are skipped with a reason.
- **`.mak` options.** A source uses `CPP_SWITCHES`, or `CPP_PROJ` when it has none. Its object must appear in the selected `LINK32_OBJS` or `LIB32_OBJS`. Only `$(INTDIR)` and `$(OUTDIR)` are expanded.
- **Errors.** The importer reports line numbers for unsupported project syntax or compiler options, project conditions other than `CFG`, and required makefile macros under unresolved conditions.

[Building from the comparison workspace](../manual/build-from-workspace.md) · [CLI reference](cli.md) · [Documentation index](../index.md)
