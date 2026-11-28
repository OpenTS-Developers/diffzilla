# Getting started

## Build diffzilla and your objects

Follow the [Qt editor build instructions](../development/building.md#optional-qt-editor) on Windows x64. Build Release for this walkthrough, put the Qt SDK’s `bin` directory on `PATH`, and run `build/gui/Release/diffzilla-gui.exe`.

You need the original PE32/x86 executable and objects from your source build. Start with an object that defines a function or data symbol you can identify in the original.

## Map the original

1. Choose **File > New project…**. Select the **Original** executable, enter a new **Project folder** and a **Name**, then press **OK**. Leave **Add names for functions the original imports from DLLs** checked if the image's import table can be read.
2. Use **File > Import names list…** to add known addresses from a [CSV names list](importing.md), or [map code and data](mapping.md) in the editor. Give the function or data symbol you want to compare the linkage name your compiler emits, such as `_update`.
3. Review where the symbol starts and what bytes belong to it. For functions, the editor can propose an extent and show evidence such as an inline jump table.

![Function review showing the proposed start, exclusive end and inline table evidence.](../images/mapping-function-review.png)

## Compare an object

1. Choose **View > Compare objects**. On **Project > Summary**, open **Settings…** and set **Objects folder** to your build output directory. Choose **This machine** for your local build path or **Shared** to store the path in the project's `diff.toml`. Choose **Apply**, then save the project.
2. Choose **Compare everything**. Open your object from the tree or the **Objects** tab. An object can appear as **no module** if the mapping has no module for it. Its definitions can still pair by name.
3. To assign paired symbols to an object without a module, choose **Create module…**. Review the proposed symbols and references before applying them. Save the mapping. See [Create a module from your object](diffing.md#create-a-module-from-your-object).
4. Double-click a paired symbol to compare its rows. The left column shows the original and the right shows your rebuild. **View > Details** explains the selected difference or an incomplete result. For initialized data, **Typed** can show fields when the rebuilt object supplies supported CodeView information.

![The Symbol page compares the original function on the left with the rebuilt object on the right. Changed instructions are marked in the rows.](../images/comparison-symbol.png)

## Fix differences and export

From a comparison row, press **Ctrl+M** to review the original location in the mapper and correct mapping errors. For a source change, rebuild the object and press **F5** to compare again. When you are working on one object at a time, enable [automatic refresh for only the open object](diffing.md#refresh-only-the-open-object). You can also [run an approved build from the workspace](building-from-diff.md) or [compare the linked executables](linked-diff.md) after linking.

When the mapping is ready to export, run **Check mapping**, fix the errors that affect the units you want, and save. Follow [Exporting](exporting.md) to write an i386 COFF export package.

If you already have an export package and a rebuilt object, you can [compare them directly](diffing.md#compare-an-export-package) without creating a mapping.

## Glossary

| Term | Meaning |
|---|---|
| Original | The PE32/x86 executable you are reconstructing. |
| Rebuilt | Objects compiled from your source, or the executable linked from that build. |
| Mapping | The project records that describe which modules own the original code and data, where symbols are, and what references point to. |
| Module | A group of allocations in the original that the mapping exports as one object. |
| Allocation | A range of original code or data assigned to one module. Project files call it a contribution. |
| Unit | An object used for comparison. A module can have more than one comparison unit. |
| Symbol | A function or data identity with a linkage name. It can refer to a location in the original. |
| Reference / relocation | A field in code or data that refers to a target. The mapping stores it as a relocation with a location, target and offset from the target. |
| Fold | A reviewed relationship between declarations that share a single physical code body in the original. |
| Export package | A directory with i386 COFF objects and records of what was exported or blocked. |
| Project revision | The on-disk format number in `project.toml`. diffzilla reads revision 2. |
