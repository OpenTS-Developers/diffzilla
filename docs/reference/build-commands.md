# Build commands reference

This page states the rules of the build panel in the comparison workspace, the **Build commands** window and the commands that prepare compile records. For the steps, see [Building from the comparison workspace](../manual/build-from-workspace.md). Command syntax and options are in the [CLI reference](cli.md).

## Build panel controls

| Control | Where | What it does |
|---|---|---|
| **Build > Build panel…** | Comparison workspace | Shows the build panel dock. |
| **Build** *object*, **Build > Build the open object**, **F7** | Build panel, workspace header, **Build** menu | Builds the object open on the **Object** or **Symbol** page. The button shows the object's file name, for example **Build auddev.obj**. With no object open, runs **Build everything**. |
| Build menu (▾ beside **Build**) | Build panel | **Build** *object*, **Build everything** and **Set up build commands…**. |
| **Build everything**, **Ctrl+F7** | Build menu, **Build** menu | Runs **Build everything**. When it is not set, opens **Build commands** at that field. |
| **Cancel** | Build panel | Stops the running command and the processes it started. The command stays approved. |
| **Build when a source file changes** | Build panel | Turns the [source-change trigger](#source-change-trigger) on. Off each time the panel opens. |
| **Set up…**, **Set up build commands…** | Build panel, Build menu, **Build** menu | Opens the [Build commands window](#build-commands-window). **Build commands…** under **Build** in **File > Settings…** opens it too. |
| Command line | Build panel | The line that **Build** runs for the open object, and the folder it runs in. Shown whenever a command is set. Its context menu has **Copy command** and **Copy folder**, each copying the full text; both are off while the line shows a problem. |
| Setup strip | Build panel | Shown when no command is set: **Command** (Build one object), **Run in**, **Save in** and **More options…**. **Build** saves the typed command, approves it and builds. |
| **Output**, **Issues** | Build panel tabs | See [build output and Issues](#build-output-and-issues). |

When a build fails, the **Symbol** page banner shows the first error of the output: the first error line of a compiler, assembler or linker that the **Issues** tab recognizes, such as `file(line): error C####:`, `error LNK####:` or Watcom's `file(line): Error! E###:`, else the first line with the word `error` and a message after it, as in `error: …`, `error MSB3073: …` or make's `Error 2` at the end of a line. Counts such as `0 Error(s)`, `no errors`, file names such as `error.cpp` and words such as `error handling` don't count. An MSBuild node number in front of a line, such as `1>`, is left out. When **Build one object** or **This object only** fails, the failure shows only while an object of the same unit is open. The unit is found by its ID, not by its object path, so the command needs no `{object}`. When **Build everything** fails, the failure shows with any object, also when **Build** ran it because there is no command for one object. A build that was cancelled, timed out or didn't start shows the panel's status instead, as does a build with no error line. **Open** *file:line* is shown when the line gives a source file, read from **Run in** like the **Issues** tab. **Copy log** copies what the **Output** tab shows. The panel opens by itself when a build fails while the dock is hidden, unless the **Symbol** page is in front and its banner shows the error line. With no command set and a command saved by an earlier version, **Build** opens **Build commands** to offer it ([earlier settings](#earlier-settings)).

## Build commands window

| Control | What it does |
|---|---|
| **Run in** | The folder every command runs in. Empty is the project folder; a relative path starts at the project folder. **Choose…** picks a folder. The line below shows the resolved folder, or **Folder not found:** and the folder. A network folder is refused. |
| **Preview for** | The object the previews use: the open object, or another object of the project. |
| **Build one object (F7)** | `[build] object_command`. The line below shows what runs for the preview object, and where the first word was found: in **Run in**, on `PATH`, or a `cmd.exe` command. |
| **Build everything (Ctrl+F7)** | `[build] command`. Previewed the same way. |
| **Placeholders** | Each placeholder with its value for the preview object. Clicking one inserts it at the cursor of the last command field used. |
| **Save in** | **This machine (.local/diff.toml)** or **Shared with the project (diff.toml)**: one choice for all build settings. An absolute **Run in** in Shared shows **Other people may not have this path.** |
| **This object only** (collapsed) | `[units."<id>"] build_command` for the preview object. It runs in place of **Build one object** when that object is built. |
| **Environment** (collapsed) | **Use the environment diffzilla started with**, or **Add the compiler's PATH, INCLUDE and other variables from** an install root of Visual C++ 6 or 5, or of Watcom C/C++ 10.6 or 10.5 ([environment](#environment)). |
| **Timeout** | Minutes, 1 to 1,440. Saved as `timeout_minutes`; 30 when not set. |
| **Approve all shared commands…** | Lists each command from a settings file that this machine has not approved, in full, and approves them together. |
| **Forget approvals on this machine** | Clears every approval for this project and stops its running builds ([approval](#approval)). |
| **Cancel**, **Save**, **Save and build** | **Save** writes the settings to the chosen file and approves each command typed in the window. **Save and build** then builds the open object. |

A field that is refused gets a red border and its message below it, and **Save** says which field to fix. Saving changes the open project and takes part in Undo and Redo; **File > Save** writes `diff.toml`. Saving to This machine leaves `diff.toml` alone. Saving to Shared removes the This machine build keys that would hide the shared ones.

## Commands

| Command | Setting | Runs for |
|---|---|---|
| **Build one object** | `[build] object_command` | **Build** with an object open. |
| **Build everything** | `[build] command` | **Build everything**, **Ctrl+F7**, and **Build** with no object open. **Build** with an object open runs it when **Build one object** is not set. |
| **This object only** | `[units."<id>"] build_command` | **Build** on that object, in place of **Build one object**. |

- **How a command runs.** Each command is one line, run as `cmd.exe /d /s /c "<line>"` in **Run in**. `&&`, `call vcvars32.bat &&`, makefiles and batch files work as in a console.
- **Text rules.** At most 32,000 bytes. Control characters, invisible format characters and line breaks are refused.
- **Which object.** Always the object open on the **Object** or **Symbol** page, never the mapper selection.

The build panel does not choose a compiler, generate a makefile, add compiler options or change link order. Build commands run only through the desktop workspace. The service, MCP and command line cannot change or run them.

## Placeholders

Placeholders are replaced at each launch for the object the command runs for. The saved command keeps the placeholder.

| Placeholder | Alias | Becomes |
|---|---|---|
| `{object_id}` | `{unit}` | The object's stable ID. |
| `{object_name}` | `{unit_name}` | The object's name in the mapping. |
| `{object}` | | The absolute object path. Needs an **Objects folder** or an object path for that object. |
| `{object_rel}` | | The object path relative to the objects folder, with forward slashes. |
| `{source}` | | The absolute source path. Needs a source path for that object. |
| `{source_rel}` | | The source path relative to the source folder, with forward slashes. |
| `{source_noext}` | | `{source_rel}` without its extension. |
| `{{`, `}}` | | One literal brace. |

- **Refused text.** A brace that is not part of a placeholder or an escape is refused, as is an unknown placeholder.
- **Quotes.** A value with a space or a parenthesis is put in quotes, unless the placeholder already sits inside quotes.
- **Refused values.** A value that contains `"`, `%`, `!`, `^`, `&`, `|`, `<`, `>` or a control character is refused at launch, and the message gives the value and the character. Values are never escaped.
- **Not set.** A placeholder the object cannot fill is shown as not set in the preview, with the reason, and **Build** gives the same reason.
- **Build everything** has no object, so its object placeholders are refused, except when it runs in place of **Build one object**.

## Approval

- **Rule.** A command runs without asking when this machine has approved its exact text, with the same **Run in** text, for this project folder. One approval covers every object.
- **Typing approves.** Saving a command typed in **Build commands** or in the setup strip approves it.
- **A command from a file asks once,** at its first **Build**, or when **Build when a source file changes** is turned on. The question shows where the command came from, the command as written, the line it becomes for the open object, and **Run in**. **Run** approves it and builds; **Cancel**, the default, runs nothing.
- **Each command asks at its own first use.** Building an object never approves **Build everything**, and a **This object only** command asks the first time its object is built.
- **Changed text asks again,** and the question shows the text approved before.
- **Approve all shared commands…** approves every listed command at once. It shows each command in full.
- **Forget approvals on this machine** clears every approval for this project, stops its running builds, and makes each command ask again. A build waiting to start is cancelled.
- **Where approvals are saved.** In this machine's application settings, outside the project folder, bound to this machine and user profile. Without a stable machine identity, approval lasts only for the current session. A project copied with its `.local` folder carries no approvals.
- **Loading a project** never starts a command, never searches `PATH` and never runs a program.

What approval covers and what it does not:

| Covered | Not covered |
|---|---|
| The exact command text and **Run in** text, for this project folder. | What the command does. Makefiles, batch files and scripts in **Run in** come from your repository; a change to them runs without asking. Approving a command means trusting the folder it runs in. |
| A changed command text, which asks again. | The program file. A replaced compiler or interpreter does not ask again. |
| Values from the mapping, which cannot add `cmd.exe` syntax: unsafe characters are refused. | Each object separately. One approval covers every object, because only the filled values change and they are restricted. |
| | The environment. It is set on this machine by you and is not part of the approval. |
| | Links and other aliases in **Run in** and object paths. They are not resolved before launch. A network **Run in** is still refused. |

## Environment

- **Default.** The command gets the environment diffzilla was started with.
- **Toolchain.** **Add the compiler's PATH, INCLUDE and other variables from** derives the variables of a [toolchain profile](#toolchain-profiles) from an install root at each build, without running a setup script. Saved as `[build.environment]` in `.local/diff.toml` only.
- **Setup scripts.** Write the script into the command: `call "C:\Program Files\Microsoft Visual Studio\VC98\Bin\VCVARS32.BAT" && nmake`. It then runs at each build.
- **Not approved.** The environment is machine-local, so changing it does not ask again.

## Toolchain profiles

The install root must be an absolute path. Derivation refuses a root that does not contain the profile's compiler.

| Profile | Install root | Compiler checked | Variables set | Added before inherited `PATH`, `INCLUDE`, `LIB` | Removed |
|---|---|---|---|---|---|
| `msvc6` | Folder with `Common` and `VC98`, for example `C:\Program Files\Microsoft Visual Studio` | `VC98\BIN\CL.EXE` | `MSDevDir` and `DevEnvDir` = `Common\msdev98`; `MSVCDir` = `VC98` | `PATH`: `Common\msdev98\BIN`, `VC98\BIN`, `Common\TOOLS\WINNT`, `Common\TOOLS`. `INCLUDE`: `VC98\ATL\INCLUDE`, `VC98\INCLUDE`, `VC98\MFC\INCLUDE`. `LIB`: `VC98\LIB`, `VC98\MFC\LIB` | `VcOsDir`, `VSCommonDir` |
| `msvc5` | The `DEVSTUDIO` folder with `SharedIDE` and `VC`, for example `C:\Program Files\DevStudio` | `VC\BIN\CL.EXE` | `MSDevDir` = `SharedIDE`; `MSVCDir` = `VC` | `PATH`: `SharedIDE\BIN`, `VC\BIN`. `INCLUDE`: `VC\INCLUDE`, `VC\MFC\INCLUDE`, `VC\ATL\INCLUDE`. `LIB`: `VC\LIB`, `VC\MFC\LIB` | None |
| `watcom10.6`, `watcom10.5` | The folder with `binnt` and `h`, for example `C:\WATCOM` | `binnt\wpp386.exe` or `binnt\wcc386.exe` | `WATCOM` = the root; `EDPATH` = `eddat` | `PATH`: `binnt`, `binw`. `INCLUDE`: `h`, `h\nt` | None |

The `msvc6` values follow the VC6 `VCVARS32.BAT`. The `msvc5` values come from the VS97 install layout and have not been checked against a VC5 setup script; review them before use. `diffzilla toolchain-env` prints the same values ([CLI reference](cli.md)).

The two Watcom profiles set the same variables. An install root with a space in its path is refused, because `wlink` stops at the space. `LIB` is left alone, because `wlink` finds its libraries through `WATCOM`. The files of the installation decide which version runs, not the profile.

The compiler of the original, `[toolchain]` in `project.toml`, is a separate setting and does not change the environment of a build. [`set-compiler`](cli-project.md#set-compiler) sets it.

## Earlier settings

Settings saved by diffzilla 0.4.3 and earlier are read, and offered once in **Build commands** under **Found a command saved by an earlier version**. Nothing changes on disk until the first **Save**.

| Saved by an earlier version | Offered as | Approval |
|---|---|---|
| `[build] command` and `run_in` | **Build everything**, unchanged. | An earlier approval of the same command and **Run in** counts. |
| `[build.unit]` (program, arguments, directory) | **Build one object**: program and arguments joined into one line with Windows quoting. Its directory, which started at the source folder, becomes **Run in**, which starts at the project folder. | Asks once. |
| `[build.all]` | **Build everything**, the same way. When both tables are set and their directories differ, the line starts with `cd /d` and the `[build.all]` directory. | Asks once. |
| A project command saved on this machine | A line for **Build one object** or **Build everything**. | Asks once. |
| An object command saved on this machine | **This object only** for that object. An argument equal to the object's ID, name or path becomes `{object_id}`, `{object_name}` or `{object}`. | Asks once. |
| A derived toolchain environment saved with a command on this machine | **Environment** with the same Visual C++ version and install root, saved in `.local/diff.toml`. | Not needed: the environment is machine-local. |
| A frozen environment, or a captured setup script | Not carried over. The offer says so and suggests `call "script.bat" &&` at the start of the command. | |

- **Old tables** are read, never written. The first **Save** writes the new keys and removes `[build.all]` and `[build.unit]` from the file chosen in **Save in**.
- **Commands saved on this machine** stay in the application settings for one release, so an earlier version still finds them.
- **Once.** After the first **Save**, the earlier commands on this machine are not offered again.

## Compile record import

**Build > Build types…** reads a compile record to build the object's types ([type builds](diff-types.md#type-builds)). The build panel does not import compile records; copy the compile line into **Build one object** instead.

- **Records.** A `compile_commands.json` record can give an `arguments` array or a `command` string. The file can be up to 8 MiB.
- **Splitting.** A `command` string is split the way a Windows program splits its own command line (Microsoft C runtime rules), without a shell. The preview shows the decoded arguments.
- **Records that cannot be selected.** A `command` string with `&`, `|`, `<`, `>` or `^` outside quotes, a doubled quote inside quotes, or a response file is shown but cannot be selected.
- **Filters.** By source, by declared output and by option text.
- **Matching.** With a current-project object selected, the picker shows its resolved source and object paths and compares each record's declared paths with them. **Only matching object paths** is offered only when the comparison is complete. A source-only match or an unavailable path leaves the full list.
- **Repeated records** are listed separately, including records with the same source and output. A path match does not prove which configuration produced an earlier object.
- **Uncertain paths.** Windows paths whose meaning depends on the order of link and parent resolution, and case aliases of files not built yet, are reported as uncertain.
- **Background work.** The database is read and matched on a worker. Cancelling the loading dialog stops the import.

## Source-change trigger

| Command | Watches | Runs |
|---|---|---|
| **Build one object** or **This object only** | The open object's source and the headers it may include | That command, for the open object |
| **Build everything** | Every object with a `source_path` in the diff settings, and their headers | **Build everything** |

- **Approval.** Only an approved command runs. Turning the trigger on asks about a command from a file first; **Cancel** leaves it off.
- **Header search.** A command line gives no compiler options, so quoted names are searched beside the including file and beside the source, then in `INCLUDE` (with the derived toolchain variables over it), then in the source folder. A header spelled from the source folder, such as `"project/unit.h"`, is found that way.
- **Scan.** The scan runs on a worker. Lines inside `#if` blocks and block comments count. The status reports the number of files and directories watched. Places where a new header would shadow the one in use are watched too.
- **Debounce.** Changes are collected until the directories have been quiet for 750 ms. The output starts with the file that triggered the build.
- **Ignored files.** Other files in the watched directories, including objects and PDBs that the build writes, start nothing.
- **Unchanged files.** A file is compared with its content when the last automatic build started, or when it was first scanned. If it is the same, the change starts nothing. The files are read on a worker.
- **During a build.** A change waits, and the command runs again after the build exits. This includes a file that had another content for a while and was changed back. If that file is not the source of an object, it starts one more build only. The includes are scanned again after each build, and a change waits for that scan. A file that the scan finds for the first time counts as changed if it was written during the build, so a build that creates a header starts one more build only.
- **Builds in a row.** When changes during a build start the next build, and this has happened three times in a row, the next build waits: 5, 10, 20 and then 30 seconds after the end of the last one. A change that is reported in the two seconds after a build, or that the scan after it finds, counts as made during the build. The status gives the file and the start time. **Build**, or another build that covers the change, starts at once and ends the wait. The count returns to zero when a build ends with no change waiting.
- **Another build.** If the project or the folder under **Run in** is in use by another build, the change waits and the command is tried again every 5 seconds.
- **Macro includes.** An `#include` that uses a macro makes some inputs unknown, and the status says so. A changed C or C++ file that no unit reads still runs the command, with a note in the output.
- **Lost notifications** run the command once.
- **Limits.** At most 256 directories. Links and other aliases are not resolved.
- **Stops** when the command, its approval, the open object or its paths change, when source paths or the source root in the diff settings change, and when approvals are forgotten. Other mapping edits do not stop it. A change made while the mapping is busy runs after the mapping settles.

## Build output and Issues

- **Output** shows stdout and stderr in one view that is updated every 40 ms. Long output does not fail the command.
- **Output limits.** The view shows the most recent output: at most 196,608 characters (192 × 1,024) and 4,000 lines. Older text is removed from the top. Output that arrives between two updates is limited to 256 KiB and 256 pipe reads. The oldest bytes over that limit are dropped, and the view shows `[display omitted N bytes]` in their place. When output was dropped or removed, the status ends with **Output view omitted N bytes and trimmed M characters.**
- **Result.** Exit code 0 is success. Other exit codes and timeouts are shown as failures. Status texts include **Build succeeded.**, **Build failed with exit code N.**, **Build cancelled.** and **Build timed out after N minutes.**
- **Timeout.** From 1 to 1,440 minutes, set in **Build commands** and saved in the settings. 30 minutes when not set.
- **Output header.** **Output** starts with `>` and the line that ran.
- **Issues** recognizes the errors, warnings and notes of Microsoft's compilers and linker, of Watcom's compilers, `wlink`, `wlib` and `wmake`, and of Turbo Assembler. `wlink`'s warning 1028, an undefined name, is listed as an error. It lists at most 256 records and 512 KiB of diagnostic text; the oldest records are removed first. Lines over 16,384 characters are not parsed. When pipe data is omitted, incomplete lines are discarded instead of joined. After any of these, the summary above the list adds **N events were omitted. See Output.** Unrecognized messages are left in **Output**. A failed build with no recognized message gets one error row with the build status.
- **Source preview.** Enter or a double-click on a source row opens a read-only preview (**Current source -** file name) at the reported line. It reads at most 2 MiB on a worker and accepts ordinary source files only. Missing files, unsupported paths and lines beyond the end of the current file get an explanation. Reported columns are shown; navigation selects the line. The preview does not use a shell or file associations.
- **Paths.** Relative paths are resolved from that run's top-level working directory. Directories used by nested compiler commands are not inferred.
- **Rebuilt object during a build.** Comparisons go on using the rebuilt object read before the build; the **Symbol** page labels it as the previous rebuilt input. Refresh and focus events do not reopen build outputs until the command exits. [After a build](#after-a-build) states what is read then.
- **Closing.** Closing the comparison workspace stops its build. Closing only the build dock hides the panel and does not cancel the command.

## After a build

When the last running build in the desktop app exits, each page reads the build outputs again. No refresh from the user is needed, and **Refresh after mapping edits** does not affect it. New reads start while diffzilla is the active application; otherwise they start when it becomes active again.

| Page | After the build exits | While another application is active |
|---|---|---|
| **Symbol** | Reads the open object again and compares it. A page that is hidden in the workspace reads when it is shown. | A function opened from the workspace is read and compared as if diffzilla were active. Otherwise the status reads **The build ended. This refreshes when you come back to diffzilla.** |
| **Project**, **View > Automatically refresh only the open object** off | The status reads **Build finished; refreshing inputs.** and the whole project is compared again, once the page has been opened in the workspace. | The open object is compared; the rest of the project waits. |
| **Project**, **View > Automatically refresh only the open object** on | Compares the open object. With no open object, nothing is compared. Project totals and coverage wait for **Compare everything**. | The open object is compared. |
| **Linked exe** | The status reads **Build finished; refresh pending.** and the linked comparison runs again while the page is showing; otherwise it runs when the page is opened. The open-object option does not apply. | The comparison waits. |
| Mapper match scores | Not refreshed by a build. A refresh that was requested during the build starts when the build exits. | The refresh waits. |

- **Object not changed.** After a successful build of the open object, when its object file did not change, the status reads **Build succeeded, but** *file* **in** *folder* **did not change. Check the Objects folder in Settings.**
- **Failed build.** The build panel is shown. Until a new comparison replaces them, the workspace labels the scores it had before the build with **These scores are from before the failed build.** An object that the failed build deleted or left partly written shows its last comparison, marked out of date, with the reason.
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
