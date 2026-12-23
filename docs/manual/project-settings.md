# Project settings

The Settings window has the paths and defaults your comparisons and builds use: where the original and your objects are, the linked executable, libraries, sources, the build command and the comparison defaults. **View > Theme** sets how every window looks.

![Each setting is saved either on This machine (.local/diff.toml) or Shared (diff.toml); a This machine value wins when both are set.](../images/project-settings-files.svg)

## Settings window

Open Settings in any of these ways. Every route opens the same window, with the same changes waiting in it.

- **File > Settings…** in the mapper or the comparison workspace.
- **Settings…** in the workspace header, on the Project page's **Summary**, or in a page's **Options…**.
- **Settings…** on a banner that reports a missing or wrong path.

### Change a value

1. Type or choose a value. **Choose…** opens a file or folder picker.
2. Beside it, choose where it's saved: **This machine (.local/diff.toml)** for a value that fits only your computer, or **Shared (diff.toml)** for a value everyone who opens the project should use. A This machine value wins when both files set one. Applying a value to Shared also removes the This machine value.
3. Press **Apply** beside the value to apply that one, or **OK** to apply every change on the page and close Settings.
4. Save the project, with **Save** at the top of Settings or **File > Save**, to write the changes to the files.

The line under each value says where the value in use comes from, for example "Set in Shared (diff.toml)", or "Not set; Apply or OK sets it in This machine (.local/diff.toml)". **Use the Shared value** shows the Shared value in the box, and **Apply** or **OK** then removes this machine's value.

Applied changes are part of the project draft, like a mapping edit: **Undo**, at the top of Settings or in the **Edit** menu, reverses them. **Cancel** closes Settings and discards every change you haven't applied. If you close the window or press Escape with changes not applied, diffzilla asks first: **Discard** or **Keep editing**.

### Check paths

Settings checks whether each path exists when the window opens or comes back to the front. **Check paths again** checks them once more. A Shared value that is an absolute path gets the note "Other people may not have this path."

A network path read from a settings file isn't checked until you allow it: the row says "Network path from the settings file. Use it to check this path." Choose **This machine** and press **Use it**.

### Problems with the settings files

- **A settings file can't be read:** a banner at the top says so, with **Open the file** and **Recheck file**.
- **The This machine file changed on disk:** you can't set a value for this machine until you reload, and the button beside the problem reads **Reload them**. It reloads the saved project and that file, and changes you haven't saved are lost.

### Original Executable

The PE32/x86 executable the project maps. The mapper also attaches it with **File > Choose executable…**; see [Mapping code and data](map-code-and-data.md#open-the-original-and-find-your-place).

### Objects folder

The folder where your compiler writes objects. The comparison workspace reads your objects from here, matched by each module's object path. Settings warns when the path isn't an existing folder. See [Comparing objects and symbols](compare-objects.md).

### Linked exe

The files of your linked build, for [Comparing linked executables](linked-compare.md). A relative path starts from the objects folder.

- **Executable file:** the executable your build linked.
- **Linker map:** the linker's map file.
- **Objects list (JSON):** the manifest of objects that went into the link.
- **Resources list (JSON):** the manifest of RES inputs. It works without a linker map.

### Library paths

`.lib` files and folders to search for library code, in order. One choice of This machine or Shared applies to the whole list. A relative path starts from the project folder.

- **Add** adds the path typed under the list, or picked with **Choose file…** or **Choose folder…**.
- **Remove**, **Move up** and **Move down** change the selected entry.
- **Apply** applies the list. **Reload list** discards list edits you haven't applied.

Each entry shows the path, where it resolves to and whether it was found. See [Comparing packages, libraries and original code](compare-other-inputs.md).

A folder is searched with its subfolders. A file in it that can't be read, such as a damaged library, is skipped. An OMF library can also have single modules that can't be read; its other modules are compared. The Project page then shows **library files skipped**, and its tooltip lists each file and why. A library added by its own path that can't be read shows as **unreadable** instead.

### Source folder

The folder your source files are in. Left empty, it is the project folder. Source file paths start from here. See [Building from the comparison workspace](build-from-workspace.md).

### Build

Shows **Build one object**, **Build everything** and **Run in**, and which file each comes from. **Build commands…** opens the window where you change them. See [Building from the comparison workspace](build-from-workspace.md#the-build-commands-window).

### Objects read from elsewhere

Open this section for an object that isn't in the objects folder.

1. Choose the object under **Object** and press **Add paths for this object**.
2. Fill in **Object file** and **Type PDB**, which start from the objects folder, and **Source file**, which starts from the source folder.
3. **Apply** or **OK** adds the paths to the settings. **Remove** clears a value.

See [Comparing objects and symbols](compare-objects.md) and, for type PDBs, [Comparing data](compare-data.md).

### Comparison defaults

The criteria and padding that comparisons start with, in the workspace and on the command line. Each one has its own This machine or Shared choice, **Apply** and **Use the Shared value**.

- **Relocation target name**, **Mapped address**, **Data value**, **Addend**, **Section**, **Relocation type** and **Relax externals:** what must match for two references to count as equal.
- **Ignore masks:** compare without the project's saved masks.
- **Padding:** **Ignore**, **Report layout findings** or **Include padding**.

What each criterion and padding choice does is in the [comparison workspace reference](../reference/comparison-scores.md#criteria). You can also set these from a comparison with **Compare > Set as project default**; see [How scores work](compare-scores.md).

The files themselves are described in [Project settings files](../reference/comparison-workspace.md#project-settings-files).

## Theme

**View > Theme** sets the look of every window: **Dark grey**, **White**, **Coffee** or **Claude Code**. It's in the **View** menu of the mapper and of the comparison workspace. The choice is saved in your user settings, never in a project file, and applies at once.

[Getting started](getting-started.md) · [Comparing objects and symbols](compare-objects.md) · [Documentation index](../index.md)
