# Build from the comparison workspace

Open the comparison workspace (for example with **View > Compare this symbol** in the mapper), then choose **Build > Build panel…**. The build panel runs your existing build command. The simplest command is the **Command** and **Run in** folder under **Build** in **File > Settings…**. Once a command is approved, the **Build** button in the workspace header or **F7** runs it without opening the panel. With none approved, they open the panel. It does not choose a compiler, generate a makefile, add compiler flags or alter link order. The compiler and options must be those required by your project.

Choose **Configure…** and enter an absolute program path and working directory. Arguments are a JSON array: each string is one argument. Spaces inside a string remain part of that argument, and `""` supplies an empty argument. Scripts need an explicit interpreter program.

A line in the review always says which environment the command gets. Expand **Environment** to change it. The command inherits the environment used to start diffzilla unless you turn inheritance off. Start from your prepared toolchain shell when needed. Local overrides are `[name, value]` pairs; `null` removes a variable and an empty string sets an empty variable.

For VC5 and VC6 you can skip the prepared shell. Choose the profile, enter the
install root and click **Derive toolchain environment**:

| Profile | Install root | Example |
|---|---|---|
| `msvc6` | The folder containing `Common` and `VC98` | `C:\Program Files\Microsoft Visual Studio` |
| `msvc5` | The `DEVSTUDIO` folder containing `SharedIDE` and `VC` | `C:\Program Files\DevStudio` |

The panel adds `PATH`, `INCLUDE`, `LIB` and the `MSVCDir`-style variables to the
overrides and lists any derived directory that does not exist. It replaces
overrides with the same names. The inherited part of `PATH`, `INCLUDE` and `LIB`
comes from the environment the command would inherit, or from the frozen snapshot
when inheritance is off. Deriving the values does not start the build. The
changes need approval before the command can run.

The VC6 values follow its setup script. The VC5 values come from the VS97
install layout. They have not been checked against a VC5 setup script. Review
them before use.

To see the values without the GUI:

```bash
diffzilla toolchain-env "C:/Program Files/Microsoft Visual Studio" --profile msvc6
```

For any other toolchain, such as VS2005, enter its setup script (for example
`vsvars32.bat`) and any arguments, and click **Run setup script**. The
panel runs the script once through `cmd`, over the environment the command
would get, and adds the variables the script set or removed to the overrides;
same-named overrides are replaced. This runs the script, so only capture one you
trust. Like any environment change, the result needs approval.

The capture is remembered with the local command, together with the script's
SHA-256. If the script changes later, **Build** refuses to start and says so;
open the review, which offers the same script, and click **Run setup
script** again. Recapturing changes the environment, so it needs approval
again too.

**Freeze effective environment** captures the selected inheritance and overrides as a complete local snapshot. The preview lists its entries. Later builds use that snapshot plus any new overrides, so starting diffzilla from a different shell uses the captured environment. Turn inheritance back on to discard the snapshot. Snapshots contain environment values and are saved only with local command settings. Freezing does not approve or run a command.

Expand **Technical details** to check the generated preview. **Save without running** remembers the configuration without granting permission to run it. Enter in a command field saves it; approval uses the separate button. **Approve and run** records approval on this machine and starts the command. Later, **Build** runs the unchanged approved command. Editing its arguments, program, directory or environment requires approval again. Reviewed local commands, explicit environment values and approval records are stored in local application settings, outside the mapping project. Loading a project never starts a command. Remembered approval is bound to this machine and user profile; without a stable machine identity, approval lasts only for the current app session.

**Import compilation database…** can fill the command from a `compile_commands.json` record with an `arguments` array or a `command` string. Filter by source or declared output and select the exact configuration. Resolve a bare compiler name to its absolute program path. The database does not record the compiler environment, so review that separately. A `command` string is split the way a Windows program splits its own command line, without a shell, and the preview shows the decoded arguments. A string that uses shell syntax (`&`, `|`, `<`, `>` or `^` outside quotes), doubles a quote inside quotes, or uses a response file stays visible but cannot be selected. A record that uses a response file cannot be saved or approved; see [Response files](#response-files). This is an editable build proposal, not a claim that a recorded build environment has been reproduced.

When a current-project object is selected, the compilation-record picker shows its resolved source and object paths. It compares declared record paths against them and offers **Only matching object paths** when evidence is complete. A source-only match or unavailable path leaves the full list visible. An export filename needs a configured objects folder before it can identify a build output; explicit per-object paths also work.

Repeated configurations stay separate, including records with the same source and output. Select each row to inspect its original arguments, or filter by an option such as `/Od`. Choose the configuration with the required flags; matching paths does not establish which configuration produced an earlier object. Windows paths whose meaning depends on link/parent ordering, and unbuilt case aliases, remain uncertain. The database is read and matched on a worker; cancel the loading dialog to stop the import.

This picker helps select a local proposal. It does not authorize a build. In object mode, the reviewed command can be saved for that object after path validation. The chosen command still goes through local review and environment setup.

## Response files

MSDEV writes each compile's options to a temporary response file (`@file`) and deletes it once the compiler has run, so a command that uses one cannot be replayed later. Record such a build instead: `diffzilla record-build` runs it with recording stand-ins that read each response file before the tool starts, and `diffzilla record-log` turns the log into compile records with the response files expanded inline. Import those records here; they name no response files. See the [CLI reference](../reference/cli.md) for both commands.

The compilation database picker shows records that reference response files. To save or approve one, import the expanded record from `record-log`. The panel refuses saved commands that replay captured response files.

## Store a command for each unit

Under **Advanced**, the command selector has **Command line**, **Project command** and **Object command**. **Command line** shows a **Command** and a **Run in** folder, the values under **Build** in Settings, and runs the command through `cmd.exe`. **Project command** uses the project-wide command. **Object command** stores a separate local command for the selected current-project object. Choose the object with **Choose object…**, or follow the mapping selection. Changing objects loads that object's saved command without running it.

In object mode, Configure can import a compilation record or accept an explicit command. Freeze its complete effective environment, then choose **Validate object paths**. The review shows the resolved source/object, program and working directory before Save or Approve is enabled. Configure validates these paths again on each review. An explicit object path or a configured objects folder is required; an export filename alone cannot identify a real build output.

**Save without running** stores the command without approving it. **Approve and run** grants this exact command and object binding on this machine. Approvals from another object or the project-wide command cannot be reused.

Before launch, after output readers stop, the worker rechecks the current object inputs and resolved paths. Retargeting a directory or program link requires another review. Mapping edits that do not change build inputs keep the approval; temporary editor work pauses a queued launch until its captured view is stable. Choosing another object cancels a build still waiting to launch. A running build continues with its reviewed command and log. The panel then loads the newly selected object when it finishes.

**Revoke approval** cancels this application's builds for the project and invalidates all remembered approvals for that project, including other object commands. Each command needs deliberate approval again. Object commands, environment snapshots and path bindings stay in local settings; saving them does not change mapper history or project files.

## Build on source change

**Build when a source file changes** runs the approved command whenever a unit's source, or a header the source may include, changes. In unit mode it watches the selected unit and runs that unit's command. In project mode it watches every unit with a `source_path` in the diff settings and runs the project command, such as an NMAKE or MSDEV build, which decides itself what to rebuild. The checkbox is available only after that exact command is approved, and it starts off each time the panel opens.

When you turn it on, the panel scans the unit's includes on a worker. It searches the way cl does: quoted names beside the including file and the source, then the `/I` directories, then `INCLUDE` unless `/X` is given. For a unit command, the scan uses that command's arguments. Import expanded compile records to include options from captured response files. A project command carries no per-unit compiler options, so in project mode the search uses the source directories, `INCLUDE` and then the source root. A header named relative to the source root, such as `"project/unit.h"` or `<shared.h>`, is therefore found even without its `/I` option. Lines inside `#if` blocks and block comments count too, so a few extra files may be watched. The status then shows how many files it watches in how many directories. It also watches the places a header would shadow the one in use: creating `x.h` beside the source, where the search looks first, counts as a change.

Changes are collected until the directories have been quiet for 750 ms, and then the command runs through the normal approved path. The output starts with the file that triggered the build. Other files in those directories start nothing, including the objects and PDBs the build itself writes. When a build is already running, the change is kept and the command runs again once that build exits. After each build the includes are scanned again.

The trigger stays out of the way in three cases:

- **A precompiled-header input changed** in a unit that uses a PCH (`/Yu`). Rebuilding only that unit would fail, so in unit mode the panel asks for a full build instead. A project command builds the PCH and its users in its own order, so it simply runs.
- **A `#include` names a macro.** Some inputs are then unknown, and the status says so. A changed C or C++ file that no unit reads still runs the command, and the output notes that the change may not affect it.
- **Directory notifications were lost.** The command runs once, since any watched file may have changed.

The trigger stops when the command, the unit, its paths or its approval change, when the units' source paths or the source root in the diff settings change, and when you revoke approval. Other mapping edits do not stop it; a change made while the mapping is busy runs once it settles. It watches at most 256 directories. Links and other aliases are not resolved: an edit made through another spelling of a path is not seen.

## During a build

The panel first waits for existing diff output readers to stop. It then launches the command and shows stdout and stderr in a bounded output view. Long output does not fail the command; the status reports omitted bytes or trimmed characters. A zero exit code reports success; other exits and timeouts remain visible. The timeout is adjustable from one minute to 24 hours.

The **Issues** tab recognizes MSVC source errors, warnings and notes, plus compiler/linker diagnostics. Activate a source row with Enter or a double-click to open a read-only preview at its reported line. Relative paths use that run's captured top-level working directory. The pane does not infer directories used by nested compiler commands; absolute diagnostic filenames avoid that ambiguity. The preview shows the file currently on disk; it can differ from the file that produced the message. Reported columns are displayed, while navigation selects the line.

The Issues list shows at most 256 records and 512 KiB of diagnostic text. Lines above 16 KiB are outside the parser's scope; omitted pipe data discards incomplete lines instead of joining unrelated fragments. Unrecognized messages remain in **Output**. Source previews read at most 2 MiB on a worker and accept ordinary source files only. Missing files, unsupported paths and lines beyond the current file receive an explanation. Opening a preview does not use a shell or the operating system's file associations.

Saving a replacement local proposal does not stop a build that is already running. The replacement needs its own approval. **Revoke approval** remains available while the old build runs and cancels it, including from another panel. A queued build that has not started is cancelled if its old approval becomes invalid.

The application does not coordinate output dependencies between builds in different directories.

Mapping edits can still compare with the captured rebuilt object while the command runs. The Symbol page labels it as the previous rebuilt input. Refresh and focus events do not reopen build outputs during this interval. When the command exits, the workspace refreshes while diffzilla is active. If the app is inactive, it waits for activation. Failed builds can leave partial outputs, which remain stale with their capture error rather than becoming a successful comparison.

**Cancel** stops the running command and its contained descendants. **Revoke approval** also removes its local approval. Closing the comparison workspace stops its build. Closing only the Build dock hides the output panel; it does not cancel the command.

## Shared project proposals

**Shared commands…**, under **Advanced**, edits the **Build all** and **Build one object** commands. The source folder, objects folder and per-object paths are in Settings. These edits share the mapper's Undo and Redo history. **Apply** changes the draft; **File > Save** writes it to disk. Applying a proposal never builds or grants approval.

The source folder and objects folder use forward slashes and are relative to the project directory; they can use `..`. Each command's directory is relative to the source folder. Per-object source and object paths are relative to the source folder and objects folder respectively. Set an objects folder before using a mapping object's default object filename, or enter an explicit object path. An export filename alone does not establish a real build output location.

**Review full project build…** and **Review object command…** expand `{unit}`, `{unit_name}`, `{source}` and `{object}` in individual arguments, then show the resulting command for local review. `{{` and `}}` keep literal braces. No options are added or reordered. Unit-dependent commands use the mapped symbol or emission by default. **Choose object…** chooses a current-project object by ID or unique name without requiring an original image, target symbol or rebuilt object. Clear that choice to follow the mapping selection again. A module with several translation units requires an explicit unit. The label shows the selected stable ID. This choice also works while viewing a saved target or package; it always selects from the current project and does not infer a build command from the artifact. A bare program name asks for its absolute location on this machine. Loading a project does not search PATH or execute its program.

Changes made in the local review stay local. Use **Shared commands…** to change the shared template. The panel labels the reviewed command's source. **Configure…** edits a separate local command. Approval still applies to the exact final program, arguments, directory and environment. Changing a shared definition, its roots or the unit paths it uses invalidates approval. Changes to masks or display preferences keep approval. Before launching, after existing output readers stop, the tool checks resolved shared paths in a worker. A retargeted directory or default-program link requires review again. Older shared approvals need one new review to capture these paths. Already running builds use their reviewed input; changes block future launches. A changed command waiting for output readers is cancelled before launch.

See [shared build proposals](../reference/project-format.md#shared-build-proposals) for the native schema and limits.

For a saved mapping, choose a build unit explicitly from the current project. Package targets have no build unit. Build commands run through the desktop workspace. The service and MCP have no build endpoint.

## Developer Studio project import

Use `msdev-import` to read compile commands from a VC5/VC6 `.dsp` project or
its exported `.mak` file. The command reads one configuration and runs no
build. `--compile-commands` writes a new compile database for the build review.
`--format json` also lists the declared configurations and skipped sources.

```text
diffzilla msdev-import Project.dsp --configuration "Project - Win32 Release" --compile-commands compile_commands.json
```

Supply the full configuration name. Case is ignored. Without the option, the
importer uses the file's `CFG=` default. If it is absent or undeclared, the
importer reports that it selected the first declared configuration. An unknown
explicit selection is an error.

For a `.dsp` file, the configuration's `# ADD CPP` supplies the project
options. Source options replace matching option families in place. New
families go before trailing `/FD` or `/c`, and `/D`, `/U`, `/I` and
`/FI` add entries. `# SUBTRACT CPP` removes options. The importer adds the
standard intermediate paths for bare `/FR` or `/Fr`, `/Fo` and `/Fd`.
It adds `/Fp` only if a precompiled-header option is present and `/Fp` is
missing. Excluded sources, custom build steps and resource compiler steps are
skipped with a reason.

For an exported `.mak`, a source uses `CPP_SWITCHES` or falls back to
`CPP_PROJ`. Its object must appear in the selected `LINK32_OBJS` or
`LIB32_OBJS`. Only `$(INTDIR)` and `$(OUTDIR)` expand. The importer reports
line numbers for unsupported project syntax or compiler options, non-`CFG`
project conditions, and required makefile macros under unresolved conditions.

Manual builds also participate in coordination for isolated type builds. Jobs
for different projects can still run together; jobs using the same project or
working directory remain serialized. A held type-build reservation prevents a
new manual build from starting. **Build > Build types…** on the Symbol page starts a type build from the GUI; see [Build types beside the real build](diffing.md#build-types-beside-the-real-build).
