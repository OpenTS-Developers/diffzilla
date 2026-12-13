# Building from the comparison workspace

The build panel runs your own build command from the comparison workspace, so you can rebuild an object and compare it again without leaving diffzilla. diffzilla doesn't choose a compiler, write a makefile, add compiler options or change the link order. The compiler and its options are the ones your project needs.

Before you start: open the [comparison workspace](compare-objects.md), for example with **View > Compare this symbol** in the mapper.

## Run a build

1. In the comparison workspace, choose **Build > Build panel…**. The build panel opens as a dock.
2. Enter your build command. The quickest way is the **Command** and **Run in** fields under **Build** in **File > Settings…**. The panel's **Settings…** button opens the same window. To run a program with a list of arguments instead, choose **Configure…** (see [Review build command dialog](#review-build-command-dialog)).
3. Choose **Build**. The first time, the **Review the command** dialog shows where the command comes from, the command, the **Run in** folder and the command line that will be launched.
4. Choose **Run**. diffzilla saves your approval on this machine and starts the command.

From then on, **Build** in the workspace header, **Build > Build now** or **F7** runs the approved command without opening the panel. When no command is approved, they open the panel instead. The panel also opens by itself when a build fails.

A command typed under **Build** in Settings runs through the system `cmd.exe`, so it can run a makefile or batch file in the **Run in** folder.

To build the object you have open, use a placeholder in the command, for example `python -B toolkit/ws.py unit ra2 {object_id} --worker diffzilla`. Each time you build, diffzilla replaces it for the object open on the **Object** or **Symbol** page. Below **Run in**, the panel shows the command that will run. The placeholders are the ones of [shared commands](build-shared-commands.md#shared-commands-dialog): `{object_id}`, `{object_name}`, `{source}` and `{object}`.

- Write `{{` and `}}` for a literal brace.
- Put quotes around `{source}` and `{object}` if a path can contain spaces.
- If a value contains a character that `cmd.exe` reads as part of the command (`"`, `%`, `!`, `^`, `&`, `|`, `<`, `>`, `(` or `)`), the build is refused. Use a project command for that object.
- With no object open, a command with a placeholder does not run.
- A command from a settings file asks for review again each time it runs for another object.

Nothing runs until you approve it: opening a project never starts a command. Approvals, commands and environment values are saved in this machine's application settings, outside the mapping project. See [approval](../reference/build-commands.md#approval) for what makes diffzilla ask again.

## Review build command dialog

**Configure…** opens the **Review build command** dialog, where you enter one program and its arguments.

1. Enter the absolute path of the program, or choose it with **Choose…**.
2. Enter the **Run in** folder, as an absolute path.
3. Enter the arguments as a JSON array, one string per argument: `["/nologo", "/c", "unit.cpp"]`. A string with spaces is still one argument, and `""` is an empty argument. To run a script, enter its interpreter as the program and the script as an argument. This dialog does not replace placeholders such as `{object_id}`, so it refuses them. Use the **Command** field or a [shared command](build-shared-commands.md) for a command that changes with the object.
4. Check the line that says which environment the command gets. To change it, expand **Environment** (see [Setting up the build environment](build-environment.md)).
5. Expand **Technical details** to check the command that will be launched.
6. Choose **Approve and run**, or **Save without running** to save the command without approving it.

Pressing Enter in a command field saves the command. It doesn't approve it. To fill the dialog from your existing build, choose **Import compilation database…** (see [Filling a command from compile records](build-compile-records.md)).

After you change the program, its arguments, the **Run in** folder or the environment, the next build asks for approval again.

## Choose which command runs

Expand **Advanced** in the build panel. The command selector has three choices:

| Choice | What runs |
|---|---|
| **Command line** | The **Command** and **Run in** values under **Build** in Settings, through `cmd.exe`. |
| **Project command** | The command for the whole project. It can come from [shared build commands](build-shared-commands.md) or from **Configure…**. |
| **Object command** | A separate command saved for one object of the current project. |

## Give an object its own command

Use an object command when one object needs a different compile line from the rest, or when you want **F7** to rebuild only the object you are working on.

1. Under **Advanced**, choose **Object command**.
2. Choose the object with **Choose object…**, or leave the choice empty to follow the selection in the mapping. When you switch objects, the panel loads that object's saved command. It doesn't run it.
3. Choose **Configure…**. Import a compile record or enter the command yourself.
4. Choose **Freeze effective environment** (see [Freeze the environment](build-environment.md#freeze-the-environment)).
5. Choose **Validate object paths**. The dialog shows the resolved source file, object file, program and **Run in** folder.
6. Choose **Approve and run**, or **Save without running**.

**Save** and **Approve** become available after the paths are validated. The object needs a path to its object file: either a path set for that object, or an **Objects folder** in Settings. An export filename alone doesn't tell diffzilla where your build writes the object.

An approval belongs to this object and this command. Another object, or the project command, can't use it. If you choose another object while a build is waiting to start, that build is cancelled. A build that is already running finishes with its own command and log, and the panel then loads the object you chose.

## Watch a build

Before the command starts, the panel waits for the comparison to stop reading the old object. The **Output** tab then shows what the command prints. **Build succeeded.** means the command exited with code 0. Any other exit code, or a timeout, shows as a failure with the output left in the panel. You can set the timeout from one minute to 24 hours.

While the command runs, you can go on editing the mapping. The comparison still uses the rebuilt object it read before the build, and the **Symbol** page marks it as the previous rebuilt input. Refreshing or switching windows doesn't read the object again until the build ends.

Very long output doesn't fail the command. The **Output** tab shows the most recent output, and the status line then says how many bytes and characters the panel left out. The limits are in [Build output and Issues](../reference/build-commands.md#build-output-and-issues).

## Check the result after a build

When the command exits, the workspace reads the build's outputs again. You don't have to refresh anything:

- **Symbol** page: the open object is read and compared again.
- **Project** page: the project is compared again, once you have opened that page in this workspace. With **View > Automatically refresh only the open object** turned on, the page compares the open object, and the project totals wait until you choose **Compare everything**.
- **Linked exe** page: the linked comparison runs again if the page is showing, or when you next open it.

These reads start while diffzilla is the active application. If you are in another application when the build ends, the **Symbol** page says **The build ended. This refreshes when you come back to diffzilla.**, and the reads start when you switch back. A build doesn't refresh the match scores in the mapper; choose **View > Refresh match scores** there.

A failed build opens the build panel, and the workspace marks its scores as measured before the failed build. A failed build can also leave a partly written object. Its comparison is marked stale, with the error from reading it, instead of being shown as a successful comparison. [After a build](../reference/build-commands.md#after-a-build) lists the rules.

## Issues tab

The **Issues** tab lists the errors, warnings and notes that the MSVC compiler and linker reported. Messages it doesn't recognize are still in **Output**.

1. Select a row in **Issues**.
2. Press Enter, or double-click it. A read-only preview of the source file opens at the reported line.

The preview shows the file as it is on disk now, which can differ from the file the compiler read. A relative path in a message is read from the build's **Run in** folder. If your build runs the compiler from other folders, use absolute file names in its messages. For the limits on rows and file size, see [Build output and Issues](../reference/build-commands.md#build-output-and-issues).

## Cancel a build or revoke approval

- **Cancel** stops the running command and the processes it started.
- **Revoke approval** cancels this project's builds in diffzilla and clears every saved approval for the project, including other objects' commands. Each command then needs your approval again. It works from any build panel, even while an older build runs. Your saved commands, environments and paths are still in the local settings.
- Closing the comparison workspace stops its build. Closing only the build panel dock hides it and doesn't stop the build.

Saving a new command while a build runs doesn't stop that build. The new command needs its own approval.

## From the command line

The build panel's commands run only in the desktop app, and the MCP service has no build tool. To make compile records from a Developer Studio project or a recorded build, see [Prepare compile records](script-command-line.md#prepare-compile-records-for-the-build-panel). For type builds, see [`type-build`](../reference/diff-command.md).

[Comparing objects and symbols](compare-objects.md) · [Setting up the build environment](build-environment.md) · [Documentation index](../index.md)
