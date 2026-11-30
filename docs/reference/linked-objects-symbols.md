# Linked objects and symbols reference

This page lists the columns, states and rules of the **Objects** and **Code / data** tabs of the **Linked exe** page. For how to use them, see [Comparing objects and symbols in the linked exe](../manual/linked-symbols.md). The scores need a map and an objects list; see the [linked inputs reference](linked-inputs.md).

## Objects tab

| **Column** | Meaning | Shown |
|---|---|---|
| **Object** | The object, in executable order, in folders from the slashes in its name. A folder shows what its compared objects match, weighted by each one's score. | Yes |
| **Input** | The objects list entry. **not bound** when there is none. | Header menu |
| **State** | See below. | Yes |
| **Match, code and data** | Share of scored code and data bytes that match. The project header's **Code fuzzy** measures functions only. | Yes |
| **Match, excusing mapping** | Also counts differences a relocation in the mapping could explain. | Header menu |
| **Match with masks** | The match with masks applied. It adds no exact-match credit. | Header menu |
| **Scored bytes** | The bytes this object's score counts. | Header menu |
| **Symbols exact** | Exact functions and data symbols out of all symbols in the object. | Yes |
| **Size confirmed** | Yes when every symbol's size is known. Otherwise the score can change. | Header menu |
| **Notes** | Problems reading or presenting this object. | Yes |

| **State** | Meaning |
|---|---|
| **Pending** | Not compared yet. |
| **Comparing** | Being compared. |
| **May change** | Compared, but the result can change until every object is compared. |
| **Matched** / **Differs** | Final. **size unconfirmed** is added when a size is not confirmed. |
| **May change: comparison stopped** | The analysis stopped. The reason is shown. |

- **Pending result.** The **Symbolic mapped definitions** result reads **pending** until the final result. One finished object does not finish the project report.
- **Display limits.** If a progress display exceeds its size limit, the object's totals still arrive and the analysis continues. Its symbol rows are shown until a later accepted result replaces them. A final display refusal leaves the summary and **Manual symbol selection** available.

## Code / data tab

| **Column** | Meaning | Shown |
|---|---|---|
| **Raw name** | The linkage name, as the object stores it. | Yes |
| **State** | The comparison's result. **comparison unfinished** and **size unconfirmed** mean the score can still change. | Yes |
| Score | The strict score. | Yes |
| **Excusing mapping** | Also counts differences a relocation in the mapping could explain. | Header menu |
| **Match with masks**, **Match with masks, excusing mapping** | The scores with masks applied. They add no exact-match credit and do not turn the raw state into an exact match. | Header menu |
| **Original scored bytes**, **Linked exe scored bytes** | The bytes the score counts on each side. They follow the padding policy. | Header menu |
| **Mapping causes** | Differences a relocation in the mapping could explain. Each is a suggestion to review. | Header menu |
| **Object**, **Linked input** | The comparison object, and the linker input the symbol was read from. | Header menu |
| **Disposition** | What the report did with the symbol, such as not analysed. | Header menu |
| **Original RVA**, **Linked RVA**, **Address change (bytes)**, **Declared size change (bytes)**, **Paired-start order** | See [Symbol layout](#symbol-layout). | Header menu |

- **Defined, no score.** Before its object is compared, a definition is listed with unavailable scores, byte counts and mapping-cause counts. It does not count as a match or as progress. A definition whose object has no input in the objects list reads **no input** in the **State** column. This state is shown on the page only; no report writes it.
- **Replacement.** Compared objects replace their rows as they arrive. The selection follows the object and definition identity.
- **Filter.** **View > Find in linked symbols** focuses it. It searches raw names, stable IDs, objects and input IDs, case-sensitively. **All objects**, **All kinds** and **All states** narrow it. Enter applies a pending filter before it opens the only result. A pending filter cannot open the old row. **Ctrl+F** (**View > Find symbol**) focuses the object tree's filter instead.
- **Sorting.** Scores, addresses and changes sort by number, including negative changes.
- **Ctrl+C** copies the whole row in the column order shown.
- **Details.** With **View > Details** open: identities, extent flags and the first diagnostics.
- **Include related output files** (in **Options…**) adds owned ranges and padding findings. They are not separate logical definitions. Symbol extents are listed separately in the details.
- **BSS** is reserved geometry.
- **Linked-only rows** can be inspected but cannot select a guessed original symbol.
- **Show in mapper** in the row menu uses an original RVA from the current read.
- **No objects list.** A banner says so once, with how to draft one.

### Selecting a symbol

- **Pairing.** Selecting a row compares it through the object's input and the saved pairing rules. A name is not a pairing override. Raw linkage names decide pairing; display strings do not.
- **Numbered names.** A compiler-numbered name is paired by what refers to it, and the comparison opens that pair. A number that nothing leads to has no comparison. See [numbered names in reports](diff-command.md#numbered-names-in-reports).
- **Manual counterpart.** Selecting from the list clears a counterpart chosen by hand. It does not save a pair or change mapping data.
- **No reopening.** The list uses the inputs already read and does not reopen build files.
- **Mapper navigation.** A newer selection in the mapper takes precedence over a queued preview.

### Manual symbol selection

**View > Manual symbol selection** has fields for **Original symbol ID or raw linkage name**, **Object ID (optional)**, one input from the objects list, and **Raw name in your object (optional)**. The raw name chooses a counterpart without saving a pair. Choose the matching input when changing objects. **View > Follow mapper** follows symbol selection in the mapper without bringing the workspace to the front.

### Symbol comparison

- **Sides.** The original on the left, the linked bytes on the right, with operand highlighting, branch navigation and previous and next difference (Ctrl+Up, Ctrl+Down). **View > Details** explains the current row.
- **Data views.** **Hex**, **Words**, **Strings**, and **Typed** where fields are available.
- **View > Show padding** changes the display only. The **Padding** choice controls scoring.
- **Still shown.** Unconfirmed extents, unavailable payloads and storage differences.
- **BSS** uses reserved geometry. No zero bytes are invented.
- **View > Show bytes** (Ctrl+B) adds each code row's raw bytes. The status bar counts differences as you move.
- **Show in mapper** (Ctrl+M) opens a current original row. Mapping repair is in the mapper and on the Object and Symbol pages.

## Symbol layout

| **Column** | Meaning |
|---|---|
| **Original RVA**, **Linked RVA** | Where the pair starts in each file. |
| **Address change (bytes)** | Linked minus original. Original `0x1180` and linked `0x1100` give `-128`. |
| **Declared size change (bytes)** | Linked declared size minus original. |
| **Paired-start order** | Whether another known pair has its start order reversed. |

- **Sizes** come from the allocation as read, before typed-record and padding slicing for the score, so they can differ from the scored-byte columns. The details list both declared sizes and whether size equality is confirmed. Inferred bounds and common declarations cannot confirm equal sizes.
- **Missing or conflicting pairs** leave the changes unavailable. Object section offsets never stand in for linked RVAs.
- **Layout differences** shows known moves, declared-size changes and start-order changes.
- **Paired-start order changes** shows strict inversions and changed ties. An inversion means another known pair has strictly reversed relative starts. Equal starts are grouped, and split or merged groups are reported separately. Logical aliases are separate rows.
- **Scope.** Ordering covers only known pairs in the selected report. Object results are provisional and compare that object's starts. The final result can add relationships across objects. Missing definitions get no guessed position.
- **No claim.** No known inversion does not prove the order of the whole program. RVA order does not prove linker input order. The page does not infer alignment per symbol.
- **Scores.** Layout findings do not change raw states, scores or thresholds. A function can score 100% while it moves.

[Linked comparison reference](linked-comparison.md) · [Comparing objects and symbols in the linked exe](../manual/linked-symbols.md) · [Documentation index](../index.md)
