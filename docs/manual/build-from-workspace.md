# Building from the comparison workspace

The build panel runs your own build command from the comparison workspace, so you can rebuild an object and compare it again without leaving diffzilla. diffzilla doesn't choose a compiler, write a makefile, add compiler options or change the link order. The compiler and its options are the ones your project needs.

Before you start: open the [comparison workspace](compare-objects.md), for example with **View > Compare this symbol** in the mapper, and open the object you want to build on the **Object** or **Symbol** page.

## Set up the first command

1. Choose **Build > Build panel…**. The build panel opens as a dock. With no command yet, it shows a short setup strip.
2. In **Command**, type the line that builds one object, as you would in a console. Use a placeholder for the part that changes per object, for example `nmake /f build.mak {object_rel}` or `python -B toolkit/ws.py unit ra2 {object_id} --worker diffzilla`. The line below shows what will run for the open object.
3. If the command must run in another folder, enter it in **Run in**. Left empty, it runs in the project folder.
4. Under **Save in**, keep **This machine** for a command only you use, or choose **Shared with the project** to save it in `diff.toml` for everyone.
5. Choose **Build**. diffzilla saves the command, approves it on this machine and builds the open object.

The command runs through the system `cmd.exe`, so `&&`, makefiles and batch files work. To start a toolchain's setup script first, write it into the command: `call "C:\Program Files\Microsoft Visual Studio\VC98\Bin\VCVARS32.BAT" && nmake {object_rel}`.

From then on, **Build** (the button carries the object's file name, such as **Build auddev.obj**), **Build > Build the open object** or **F7** builds the object open on the **Object** or **Symbol** page. The line under the button always shows the command it runs and the folder it runs in. Right-click it, or press the context-menu key with the line focused (Tab reaches it), for **Copy command** and **Copy folder**, which copy the whole text even when the panel cuts it short.

## The Build commands window

**Set up…** in the panel opens **Build commands**, where every build setting is in one place. The menu beside **Build**, **Build > Set up build commands…** and **Build commands…** under **Build** in **File > Settings…** open it too.

- **Build one object** runs for the open object. **Build everything** runs for the whole project: from the menu beside **Build**, with **Ctrl+F7**, or when no object is open. If only **Build everything** is set, **Build** on an object runs it.
- Each command shows the line it becomes for the object in **Preview for**, and where its first word was found. Pick another object in **Preview for** to check it.
- Click a placeholder in **Placeholders** to put it at the cursor. The list shows each value for the preview object.
- **This object only** gives one object its own command, in place of **Build one object**.
- **Environment** adds the variables of a VC5, VC6 or Watcom compiler (see [Setting up the build environment](build-environment.md)).
- **Timeout** stops a build that runs longer, from 1 minute to 24 hours.

A field the window can't accept gets a red border and says why below it. **Save** writes the settings and approves the commands you typed. **Save and build** then builds the open object. Saving is part of the mapper's Undo and Redo, and **File > Save** writes `diff.toml`.

The placeholders, and the characters a value can't contain, are in the [placeholders table](../reference/build-commands.md#placeholders). In short:

- `{object_id}` and `{object_name}` give the object's ID and name. `{object}` and `{source}` give absolute paths; `{object_rel}`, `{source_rel}` and `{source_noext}` give paths relative to the objects and source folders.
- Write `{{` and `}}` for a literal brace.
- A value with a space is put in quotes for you.
- A value that contains a character `cmd.exe` reads as part of the command (`"`, `%`, `!`, `^`, `&`, `|`, `<` or `>`) is refused, and the build says which value and character.

## A command from a settings file

A command that comes from `diff.toml`, from a project you copied or pulled, or from a `.local/diff.toml` edited outside diffzilla, asks once before its first run. The question shows where the command came from, the command as written, the line it becomes for the open object and **Run in**.

- **Run** approves the command and builds. The approval covers the command for every object.
- **Cancel**, the default, runs nothing.

Each command asks at its own first use: building an object never approves **Build everything**. When the command text changes, it asks again and shows the text you approved before. To approve every command from the settings files at once, choose **Approve all shared commands…** in **Build commands**; it lists each command in full.

Opening a project never starts a command. Approvals are saved in this machine's application settings, outside the project folder. An approval covers the command text and **Run in**, not what the command does: makefiles, batch files and scripts in **Run in** come from your repository, and a change to them runs without asking. Approve a command only if you trust the folder it runs in. [Approval](../reference/build-commands.md#approval) lists what it covers and what it doesn't.

## Commands from an earlier version

If you set up build commands with diffzilla 0.4.3 or earlier, **Build commands** shows them once under **Found a command saved by an earlier version**, written as lines. Choose **Use for Build one object** or **Use for Build everything**, check the line, and choose **Save**. An object command saved on this machine is offered as **This object only** for its object. Frozen environments and captured setup scripts aren't carried over; the offer says so.

Nothing changes on disk until you save. A command you take from an earlier version asks once before its first build. [Earlier settings](../reference/build-commands.md#earlier-settings) lists each case.

## Watch a build

Before the command starts, the panel waits for the comparison to stop reading the old object. The **Output** tab then shows the line that ran and what the command prints. **Build succeeded.** means the command exited with code 0. Any other exit code, or a timeout, shows as a failure with the output left in the panel.

While the command runs, you can go on editing the mapping. The comparison still uses the rebuilt object it read before the build, and the **Symbol** page marks it as the previous rebuilt input. Refreshing or switching windows doesn't read the object again until the build ends.

Very long output doesn't fail the command. The **Output** tab shows the most recent output, and the status line then says how many bytes and characters the panel left out. The limits are in [Build output and Issues](../reference/build-commands.md#build-output-and-issues).

## Check the result after a build

When the command exits, the workspace reads the build's outputs again. You don't have to refresh anything:

- **Symbol** page: the open object is read and compared again.
- **Project** page: the project is compared again, once you have opened that page in this workspace. With **View > Automatically refresh only the open object** turned on, the page compares the open object, and the project totals wait until you choose **Compare everything**.
- **Linked exe** page: the linked comparison runs again if the page is showing, or when you next open it.

These reads start while diffzilla is the active application. The object open on the **Symbol** page is the exception: it is read and compared even while you are in your editor, so its new diff is ready when you switch back. The rest of the project is compared when you switch back. Outside the workspace, the **Symbol** page says **The build ended. This refreshes when you come back to diffzilla.**, and the reads start when you switch back. A build doesn't refresh the match scores in the mapper; choose **View > Refresh match scores** there.

If the build succeeded but the open object's file didn't change, the status says so and names the file and folder. The build probably wrote its object somewhere else: check the **Objects folder** in Settings.

When a build fails, the **Symbol** page goes on showing the diff from before the build, and its banner shows the first error of the output, such as `unit.cpp(12): error C2065: 'count': undeclared identifier`. **Open unit.cpp:12** opens the file in the program Windows uses for its type, and the status bar gives the line. **Copy log** copies the output. A failed build of one object shows only with that object, and a failed **Build everything** with every object. When the output has no error line, or the build was cancelled or timed out, or another page is in front, the build panel opens instead. The workspace marks its scores as measured before the failed build. A failed build can also delete the object or leave a partly written one. The pages then show the object's last comparison, marked out of date; see [Rebuild and refresh](compare-fixing.md#rebuild-and-refresh). [After a build](../reference/build-commands.md#after-a-build) lists the rules.

## Issues tab

The **Issues** tab lists the errors, warnings and notes that Microsoft's and Watcom's tools and Turbo Assembler reported. Messages it doesn't recognize are still in **Output**.

1. Select a row in **Issues**.
2. Press Enter, or double-click it. A read-only preview of the source file opens at the reported line.

The preview shows the file as it is on disk now, which can differ from the file the compiler read. A relative path in a message is read from the build's **Run in** folder. If your build runs the compiler from other folders, use absolute file names in its messages. For the limits on rows and file size, see [Build output and Issues](../reference/build-commands.md#build-output-and-issues).

## Cancel a build or forget approvals

- **Cancel** stops the running command and the processes it started. The command stays approved.
- **Forget approvals on this machine**, in **Build commands**, stops this project's builds and clears every approval for the project. Each command then asks again at its next build. Your commands stay saved.
- Closing the comparison workspace stops its build. Closing only the build panel dock hides it and doesn't stop the build.

## From the command line

The build panel's commands run only in the desktop app. No `diffzilla` command and no MCP tool changes or runs them. To make compile records from a Developer Studio project or a recorded build, see [Prepare compile records](script-command-line.md#prepare-compile-records-for-the-build-panel). For type builds, see [`type-build`](../reference/diff-command.md).

[Comparing objects and symbols](compare-objects.md) · [Setting up the build environment](build-environment.md) · [Documentation index](../index.md)
