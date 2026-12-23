# Adding a MAP and an objects list

The linker map tells diffzilla where each symbol landed in the linked exe, and the objects list tells it which object file or library member each part came from. With both, the **Linked exe** page can score each object and symbol by its linked bytes. Without them, it compares only the file bytes and headers.

Before you start: link your project with its usual compiler and linker options, and compare the linked exe as described in [Comparing linked executables](linked-compare.md).

## Add the linker map

1. Find the map your real build writes beside the linked exe.
2. In **Inputs…**, choose the map under **Linker map (optional)**.
3. Press F5.

The map must come from the same link as the linked exe: diffzilla checks its timestamp, preferred base and entry point against the executable and refuses a map that doesn't match. Masks can't override this check. It reads the MS LINK PE32 map format, including the VC5 and VC6 formats.

It also reads maps from Watcom's WLINK 10.x. Link with `option map` and `option mangledname`: without the second one the map has readable C++ names, which match no object. Add `option statics` to list static functions and variables too. The [reference](../reference/linked-inputs.md#wlink-maps) lists what a WLINK map lacks.

If your real build can't write a map, you can link the same objects a second time with `/MAP`. diffzilla accepts that map only from the command line, after it checks that the second link matches the real one. See [Use a MAP from a variant link](linked-command-line.md#use-a-map-from-a-variant-link).

## Prepare the objects list

1. After the map is read, choose **Prepare objects list** on the **To do**, **Objects** or **Code / data** tab.
2. diffzilla drafts the list from the map and your project. It writes the list beside the map, never over an earlier one, and starts using it. The list doesn't pin the map, so it still applies after you build again.
3. Check **What was read** in **Inputs…**, and the **Input** column on the **Objects** tab. Anything the project couldn't bind or find is left out of the list.

If the list is missing or refused, or you clear its path under **Inputs…**, the same three tabs offer **Prepare objects list** again. A list that pins an earlier map says so in the banner. Lists that diffzilla 0.4.3 and earlier drafted pinned the map; the page removes that pin the next time it reads them.

The draft binds each object in the map to the comparison object with the same file name. A library member, such as `LIB:member.obj` in the map, is found in the archive:

- When the object has a [library record](compare-other-inputs.md), the draft uses the member of the recorded archive.
- Without a record, the draft finds the member in the archive by its file name.
- A DLL from an import library, such as `kernel32:KERNEL32.dll`, is not an object. LINK makes its thunks and IAT entries, and the **Imports** tab compares them. The draft leaves it out of the list with one note per DLL.

The draft looks for libraries in the objects folder, the folder above it, the map's folder and the folders of the project's **Library paths** (a folder entry, or the folder of a `.lib` entry). The C runtime library (for VC5 and VC6, `LIBC.lib`) is usually in the compiler's own folder, so add that folder to **Library paths** in Settings, or copy the library into one of the other folders. Its members define absolute symbols such as `__except_list` that the map doesn't list. When the draft can't find a library the map names, the page says which one and what it costs: without the C runtime library, functions with exception frames stay unfinished. The [linked inputs reference](../reference/linked-inputs.md#drafted-objects-lists) has every binding rule.

## Write an objects list yourself

The objects list is a JSON file. Each entry gives an ID, the object's origin as the map prints it, and the path of the object or library. An optional `unit` binds the entry to a comparison object. The [linked inputs reference](../reference/linked-inputs.md#objects-list) gives the format, and every key and limit.

An entry's ID or file name doesn't bind it to a comparison object on its own. Without a `unit`, the object's symbols have no score.

## What the objects list adds

With the map and objects list, diffzilla places each section of each object in the linked exe, compares its bytes and checks each relocated address. Masks don't hide a failed check. A failure can mean an object is out of date, or a linker change diffzilla doesn't model. The [reference](../reference/linked-inputs.md#object-checks) describes each check.

## From the command line

`diffzilla link-inputs` drafts the objects list, and `diffzilla diff --mode linked` takes it with `--map` and `--link-inputs`. See [Add a MAP from the real link](linked-command-line.md#add-a-map-from-the-real-link) and [Check the objects used for the link](linked-command-line.md#check-the-objects-used-for-the-link).

[Comparing linked executables](linked-compare.md) · [Comparing objects and symbols in the linked exe](linked-symbols.md) · [Documentation index](../index.md)
