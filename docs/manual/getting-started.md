# Getting started

diffzilla helps you rebuild a PE32/x86 executable from source. You map the original's code and data, compare your rebuilt objects with it, fix what differs, and export i386 COFF objects from the saved mapping. This page walks that loop once and links to the guide for each step.

![The workflow: map the original, compare your rebuilt objects with it, fix the mapping or your source and compare again, then export objects from the saved mapping.](../images/getting-started-workflow.svg)

If the program was built with Watcom, also read [Working on a Watcom program](build-watcom.md).

## Get diffzilla and your inputs

1. Follow the [Qt editor build instructions](../development/building.md#optional-qt-editor) on Windows x64. Build Release, put the Qt SDK's `bin` folder on `PATH`, and run `build/gui/Release/diffzilla-gui.exe`.
2. Have the original PE32/x86 executable and the objects from your source build ready.
3. Pick a first object that defines a function or data symbol you can find in the original.

## Map the original

1. Choose **File > New project…**. Choose the **Original** executable, enter a new **Project folder** and a **Name**, and press **OK**. Leave **Add names for functions the original imports from DLLs** ticked if the image's import table can be read.
2. Add names. Choose **File > Import names list…** to add known addresses from a [CSV names list](map-importing.md), or [map code and data](map-code-and-data.md) by hand in the mapper. Give the symbol you want to compare the linkage name your compiler emits, such as `_update`. If you have no names but much of the source, [your objects can name the original](map-without-names.md).
3. Check where the symbol starts and which bytes belong to it. For a function, **Define function** proposes an extent and shows what it found, such as an inline jump table.

![Function review showing the proposed start, the end (not included), and an inline table.](../images/mapping-function-review.png)

When you reopen a project with an **Objects folder**, it opens in the comparison workspace. Choose **View > Mapper** to return to the mapper and **View > Comparison** to switch back. See [Using the mapper window](map-editor.md).

## Compare an object

1. Choose **View > Compare objects**. On the Project page's **Summary**, press **Settings…** and set the **Objects folder** to your build output folder. Choose **This machine** for a path that only fits your computer, or **Shared** to save it in the project's `diff.toml`. Press **Apply**, then save the project. See [Project settings](project-settings.md#settings-window).
2. Choose **Compare everything**. Open your object from the tree or the **Objects** tab. An object shows as **no module** when the mapping has no module for it. Its definitions can still pair by name.
3. To give paired symbols a module, choose **Create module…**, review the proposed symbols and references, apply, and save. See [Fixing differences](compare-fixing.md).
4. Double-click a paired symbol to compare its rows. The left column is the original and the right is your rebuild. **View > Details** explains the selected difference, or why a result is incomplete. For initialized data, the **Typed** view can show fields when your object has supported CodeView information.

![The Symbol page compares the original function on the left with the rebuilt object on the right. Changed instructions are marked in the rows.](../images/comparison-symbol.png)

The workspace and its pages are described in [Comparing objects and symbols](compare-objects.md).

## Fix differences

- **A mapping mistake:** press **Ctrl+M** on a comparison row to open that place in the mapper, then correct the mapping.
- **A source difference:** change your source, rebuild the object and press **F5** to compare again. When you work on one object at a time, turn on automatic refresh for only the open object; see [Fixing differences](compare-fixing.md).

You can also [run an approved build from the workspace](build-from-workspace.md), and after linking, [compare the linked executables](linked-compare.md).

## Export objects

When the mapping is ready, choose **Check mapping**, fix the errors that affect the modules you want, and save. Then follow [Exporting objects](project-exporting.md) to write an i386 COFF export package. [Checking, saving and undoing](project-saving.md) explains what Check and Save do.

## Start from an export package instead

If you already have an export package and a rebuilt object, you can [compare them directly](compare-other-inputs.md) without creating a mapping.

## Copy the version for a bug report

1. In the editor or comparison workspace, choose **Help > About diffzilla**.
2. Choose **Copy**, then paste the details into your report. They include the version, build date, Qt version and, when available, the full commit ID.

## Look up a term

The words used across these guides, such as *module*, *allocation*, *unit* and *relocation*, are defined in the [glossary](../reference/glossary.md).

[Mapping code and data](map-code-and-data.md) · [Documentation index](../index.md)
