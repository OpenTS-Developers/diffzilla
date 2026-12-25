# Comparing data

When the selected symbol is initialized data, the Symbol page shows bytes instead of instructions. You can switch between four views of the bytes, read each relocated field, label the bytes with the fields of your object's type, and give diffzilla the types when your build writes them to a PDB.

![The Symbol page compares the original function on the left with the rebuilt object on the right.](../images/comparison-symbol.png)

## Choose a view

Choose **Hex**, **Words**, **Strings** or **Typed** beside the table. Data with relocated fields opens as **Words** and other data as **Hex**, until you choose a view. The view changes only what you see: scores, sizes, criteria, repair targets and the project don't change. Applied, saved and package sources use the same views. Switching views leaves the same byte offset selected, without moving the mapper again.

- **Hex** shows 16 bytes per row and an ASCII column. A relocated field shows `??` and a chip with its target. A field that crosses a row boundary has continuation labels. `!!` means the initialized bytes are missing.
- **Words** gives each relocated field its own row: `??` for its four bytes, then the name it points at. Plain bytes between fields are grouped as little-endian `dd`, `dw` or `db` values with their text beside them. Fields are never split, including unaligned ones. Partial words and missing bytes are marked. Fields that overlap, on one side or across the sides, count as differing fields and share one row.
- **Strings** decodes the bytes as ASCII, Windows-1252, Shift JIS or UTF-16LE. NULs and control characters are escaped, and invalid sequences show their bytes as escapes. A NUL never ends the symbol. A multibyte character can continue across rows. Relocated fields are chips outside the quoted text.
- **Typed** labels the bytes with the fields of the rebuilt object's type. See [Read typed fields](#read-typed-fields).

The encoding and word size you choose apply only to this page.

## Read a relocated field

Hover over a row to read every relocated field in it, the one under the pointer first: its offset from the start of the data, its relocation type, whether the sides agree, and what each side points at with its addend and raw name. The original's target address appears when it's known. Your object's target address appears only when the mapping can resolve the name, because an object has no addresses of its own. The field's section and size aren't read with the input, so the tooltip shows only the kind of storage.

- Click a field to select it. **View > Details** then lists it first, and **View > Follow rows** goes to that field's address instead of the row's start. Clicking elsewhere in the row goes back to the row's address. In code rows, clicking a relocated operand's name does the same.
- **Edit > Copy field's target name** and **Copy field's target address**, also on the row's right-click menu, copy the selected field, or the row's only field.

## Line up inserted data

**Line up equal bytes**, on by default, lines up data that was inserted or removed in **Hex** and **Words**, when that pairs more bytes than position does. One added vtable slot then marks one row instead of every row after it. Each side shows its own offsets.

A vtable slot can match although the two sides show different names. Your object has a weak reference with a default, and the original has the default because its link found no definition. The row then says so on your object's side: `first {weak -> __purecall}`. Rows that **Line up equal bytes** moves follow the same rule.

This is display only: data scores still compare by position, and the summary line says so when rows are realigned. Rows are paired by position when masks apply, or when the sides differ more than the alignment can follow.

## Read the data statistics

Data and BSS show a one-line summary beside the view controls. Hover over it, or open **View > Details**, for the full statistics: the size on each side, equal and compared bytes, equal and total relocated fields, and differing tails. A relocated word counts once. The field counts separate differences the mapping explains, fields missing on one side, and other differences.

A count of missing fields is a finding to inspect, not a reason to add a relocation. The counters and states are defined in [Data statistics](../reference/comparison-scores.md#data-statistics).

BSS has no initialized bytes, so the page shows its size and layout. A function that contains declared data still shows instruction rows; select its data member on its own to use these views.

## Read typed fields

**Typed** reads the bytes using the CodeView type of your object's symbol. It shows each member's name, type, offset and bitfield position where available.

- Nested structs and unions show paths such as `inner.count`, with offsets from the start of the symbol. Union members can label the same bytes.
- Values are shown as integers, enum numbers with their enumerator (`= 2 (Green)`, or the number alone when no enumerator matches), bitfield values, booleans, escaped characters, pointer words that aren't relocated, and `float`, `double` and `long double` values. A `long double` that isn't the same value as a double prints as a hexadecimal float with every digit. NaNs show their raw bits, and the sign of zero is shown.
- A by-value array lists its elements as `name[0]`, `name[1]` and so on, up to 256 elements. Character arrays are one field. A global array lists `[0]`, `[1]`.
- A relocated field is shown as its symbol; its addend isn't shown as an address. Pointers aren't followed.
- Gaps in a complete layout that isn't a union are labelled probable padding. They don't leave anything out of the score.
- Values that can't be decoded show their raw bytes. A partial or missing type is explained, and the raw bytes are still available. When nesting goes past the expansion limits, or a nested record isn't supported, the view says so and still shows the valid top-level fields.

The type comes from your object, so the same labels on the original's bytes are a guess about its layout. The Typed view never changes mapping sizes, scores, masks or the padding policy.

## Compare the record or the whole allocation

Sometimes the compiler allocates more bytes than the symbol uses. For a COMDAT whose CodeView type is smaller than its allocation, and for supported VC5/VC6 RTTI records, two buttons beside the view controls choose what to compare:

- **Use record bounds** compares the declared record on your object's side. The original's size is decided on its own.
- **Full allocation** compares every byte of the allocation, including zero tails.

In a VC6 program, an RTTI record named `??_R3…` can be exact although one byte of `attributes` differs. It is a flag that VC6 sets or leaves out regardless of the class, and the row says so. See [The repeated-base flag](../reference/comparison-evidence.md#the-repeated-base-flag-in-rtti-records).

The scope line in **View > Details** shows the compared sizes, the full allocations and how many trailing bytes are unexplained. Unexplained tail bytes are compared and aren't assumed to be padding. The choice applies only to this page and isn't saved as a project default. A matching score doesn't confirm an uncertain original size.

## Read types from a PDB

Objects compiled with `/Z7` contain their types. Objects compiled with VC5/VC6 `/Zi` write them to a separate PDB, which diffzilla needs to read.

| Control | Where | Which PDB | After F5 | Edits settings |
|---|---|---|---|---|
| **Type PDB** | Settings, under **Objects read from elsewhere** | The object's default, relative to the objects folder. Applied and saved mappings each use their own setting. Export packages don't use project settings. | Read again. | Yes. |
| **Type PDB…** | Under **Your object** in **Options…**, or the **Build** menu | A matching VC5/VC6 PDB 2.00 file that you pick, for this page. | Your choice is used, and read again. | No. |
| **Find PDB** | Beside **Type PDB…** | The PDB the loaded object refers to, as if you had picked it with **Type PDB…**. | As **Type PDB…**. | No. |
| **Clear PDB** | Beside **Type PDB…** | None: the types in the object itself. The object's default is ignored on this page. | Still cleared. | No. |
| **Use the object's PDB setting** | Beside **Type PDB…** | Removes your choice and reads the default again. | The default is used. | No. |

- A renamed or moved PDB works if its signature matches the object and its age is at least the one the object asks for.
- A choice made with **Type PDB…** applies to your object, or the selected library member, including comparisons against a saved mapping or an export package.
- **Type PDB…** never opens the build machine's PDB path recorded in the object; **Find PDB** does.
- The row shows the file in use; its tooltip has the full path, the PDB's hash and the comparison identity.
- Changing the PDB choice refreshes inferred sizes and the Typed view. F5 and switching back to diffzilla read both the object and the PDB again.

If the PDB is missing or doesn't match, the old rows are marked stale and repair actions are off. Clear the choice, choose another file, or fix the file and press F5. Another program writing the PDB can make the read fail; try again when the build finishes.

On the Project page, **Find type PDBs from objects** under **Inputs…** does the same for every object, and the header says how many PDBs were found this way.

## Build types beside the real build

If your real build uses `/Zi` and the PDB isn't at hand, or you want full CodeView types without changing the real build, diffzilla can compile one unit again with `/Z7` into a separate folder. The result is a type object, used only as a hint.

1. On the Symbol page, choose **Build > Build types…**.
2. Pick a `compile_commands.json`, the record that compiles the object, and the compiler profile.
3. The dialog shows the command it will run and its fingerprint. Nothing runs until you click **Run type build**, which approves that command for one run.

Type objects go to `.local/diffzilla/types` in the project. The real build's object, PDB and precompiled header are never written. A running GUI build refuses the type build, and the type build blocks GUI builds until it finishes.

After a type object is published, the line under the PDB controls shows the type it declares for the displayed symbol, marked as a hint. A hint never changes a size, a mask or a score. A type object becomes stale when a file it was compiled from changes, or a new file appears earlier in the include search path; see [When a type object is current](../reference/diff-types.md#when-a-type-object-is-current).

## From the command line

For PDB options, see [PDBs and types](../reference/diff-types.md#pdbs-and-types). `diffzilla type-build` builds type objects; see [Type builds](../reference/diff-types.md#type-builds).

[Comparing objects and symbols](compare-objects.md) · [Reading a symbol comparison](compare-symbols.md) · [Documentation index](../index.md)
