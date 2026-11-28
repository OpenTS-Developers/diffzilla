# Using the editor

The editor opens one project per window on Windows x64. It reads PE32/x86 images and exports i386 COFF objects without running or patching the executable. Start with [Mapping code and data](mapping.md); see [Supported formats](../reference/supported-formats.md) for compatibility.

## Open a project and attach its image

**File > Open project** opens the directory containing `project.toml`. **File > New project** asks for an executable, name and new destination, displaying image facts before writing. **Add names for functions the original imports from DLLs**, ticked by default, adds a saved group you can undo. **Edit > Seed imports** adds it to an open draft and refuses an already claimed table.

The editor tries a remembered executable, the manifest filename beside the project, then `DIFFZILLA_IMAGE`; explicit `--image` takes precedence. **File > Choose executable** verifies SHA-256, image base and size before attachment. Without it, metadata remains browsable but bytes, discovery and scans are unavailable, and a banner above the listing says so: each row is then one contribution, with no bytes or instructions. Image paths and layout stay in local settings.

The toolbar provides Back, Forward, Go to address, Save, Undo, Redo and Check mapping; **File** has New, Open and Export. Undo and Redo use icon-only buttons; hover for the action and group name, or use **Edit > Undo/Redo**. **View** controls RVA, byte and raw-name columns, and **View > Panels** opens the other panels. A new layout starts with the listing, Symbols and the Inspector. Diagnostics and Operations open when needed. A window layout saved by an earlier version is replaced once by this default.

On the Allocation tab, **Edit allocation** expands the storage form and **Technical details** expands alignment and file facts; both start collapsed. Allocation/Symbol forms reflow labels above fields in narrow docks and scroll vertically; long names do not force window width. The listing has a minimum width; resize or hide optional columns as needed. The cursor tooltip shows shortened ownership text. Scrolling over a closed dropdown scrolls the pane without changing its selection.

The image summary counts import entries even when their identities are
unavailable. Automatic import seeding requires known ASCII names or ordinals.
Agreeing declarations of one IAT slot share one symbol; opaque/conflicting
identities and overlapping or out-of-table slots require review. An identity
refusal leaves the current project open and creates no destination directory.
To start mapping that image manually, retry with **Add names for functions the original imports from DLLs** unticked.

## Browse addresses and ownership

Select a module in Symbols to highlight its ownership and choose the module-check/export scope. The listing still covers the whole image, including other modules' destinations. **All modules** requests project-wide checks. **View > Panels > Modules** lists byte counts and match progress, with the relative object path on hover. Right-click its header to show contribution counts. A click selects a module; a double-click also visits its first allocation. New and Rename edit the module; Delete requires its allocations and historical range references to be dealt with first.

| Control | Use |
|---|---|
| G or Ctrl+G | Go to a hexadecimal address in explicit VA or RVA mode |
| Ctrl+1, Ctrl+2, Ctrl+3 | Open the comparison workspace with **View > Compare this symbol**, **Compare objects** or **Compare linked exe** |
| Alt+Left / Alt+Right | Return through address visits |
| Wheel, scrollbar, Arrow/Page keys | Scroll adjacent addresses |
| Enter or double-click in the listing | Follow a saved reference or decoded operand address |
| Shift selection, Ctrl+C | Select and copy buffered rows |
| X in a listing, symbol or contribution view | Pin incoming references |

A VA includes the project's image base; an RVA is relative to that base. A file offset identifies bytes in the PE file and can differ from the RVA. Definition **Start VA** and **End VA (exclusive)** use hexadecimal VAs even without an attached image. Sizes, alignment, file offsets and addends remain quantities or offsets. Saved metadata uses RVAs.

Click a byte to select that exact byte, including a second reference field within one instruction. Clicking a row or moving by keyboard selects its start. An interior address jump goes to the requested byte. The cursor line at the right of the status bar shows **File**, **VA**, and **module / section / contribution + offset**; gaps are unassigned and overlaps name competing owners. Scrolling does not move this cursor, change the inspected reference or add address-history visits.

Symbols searches readable names, raw linkage, full signatures and stable IDs. The list loads more matches as you scroll, and the line under it counts them; same-address or same-name symbols remain distinct. Double-click one to visit it. Display names take precedence over automatic MSVC demangling. **View > Show raw symbol names** changes presentation only, never linkage or object output. **View > Refresh match scores** adds a Match column with each symbol's diff score; see [match scores](diffing.md#match-scores-in-symbols).

## Read the listing

![Ownership listing with the Modules dock and Contribution inspector](../images/mapping-ownership.png)

Contribution headings identify owner, section and extent; an interior symbol label does not start a new contribution. A **Function** band marks the start of each function inside it. The Kind column distinguishes code, data, BSS, gaps and conflicts using text as well as color. Hover over the Kind or Bytes header for what each kind and underline means, or turn on **View > Show legend** to keep that key above the listing.

Press **C** for **Decode as code** on unassigned, file-backed bytes. **Code preview (unassigned)** creates no ownership or undo step; toggle it off to restore raw rows. A later allocation ends the preview. **Not reached** instead belongs to an existing Code contribution, but no analysed path leads to it. Its owner remains visible, and a run of `nop` there folds into one **Padding** row. Neither label establishes a function boundary. Invalid/raw fallback bytes remain data rows, and overlaps remain conflicts rather than acquiring a reassuring code label.

Instructions show original operands, coloured by kind, with the referenced operand marked like its bytes; Reference shows the saved binding separately. The inspector shows disagreements between an observed address and the saved binding. **Technical details** shows linkage, IDs, field encoding, state and provenance. An eligible unambiguous four-byte initialized-data field gets a `dd` row with its original DWORD. Malformed/overlapping fields stay raw with a reason. This display neither infers types nor accepts references. BSS distinguishes physical observations from virtual zero-fill without changing its reserved-storage export.

## Edit storage and symbols

**Edit > Create allocation…** proposes the selected rows' extent. Review Module, Section, Kind and exclusive boundaries. **Edit allocation** on the Allocation tab also edits Alignment and COMDAT, and applies the fields together. Allowing overlaps and section crossings records a deliberate conflict; it does not clear diagnostics. Choose an exact owner before inspecting overlapping claims.

**Split at cursor** carries symbols and fields at or after the selected byte into the tail. **Merge next** joins compatible adjacent storage and preserves binding destinations. Delete refuses dependent symbols or references. A split through a four-byte field, incompatible merge or resize that strands owned records refuses the entire group. Gaps offers navigation to unassigned spans and overlaps. Detailed rules are in [Edit requests](../reference/edit-requests.md).

Press **P** for **Define function**. Review native branch/table discovery, primary storage, shared and detached targets, unresolved exits and limits. End, Name, Module, Section and Binding remain editable. Uncertainty acknowledgment and detached selections start unchecked; acknowledgment never bypasses unsafe layout checks. Acceptance rechecks the current input and creates code, a Function symbol with unknown optional size, and unresolved references in one group. Shared storage stays with its existing owner. Cancel changes nothing; stale proposals require new review. **Use manual contiguous definition** lets you enter an explicit interval instead.

Press **D** for **Define data**, reviewing the selected extent and storage kind. It creates storage and a Data symbol together. Initialized Data/Read-only data copy source bytes; BSS reserves size without a raw COFF payload. A physically backed BSS range still shows its observed file offset. Reference source fields cannot live in BSS.

Press **N** to rename the cursor symbol, or create one at an owned unnamed address. The Symbol tab shows address, ownership and incoming reference counts; edit Linkage name, Display name, Binding, Kind, Size, Allocation and Type there. Choose the exact identity when several symbols share an address. Size does not resize storage. Type selects an existing opaque type; **No type** clears it. The Type row appears only when the project has types. Type creation uses the separate edit workflow. Local binding is refused while accepted references from another module target the symbol.

## Inspect and decide references

**Edit > Scan module for relocations** or **Scan selection for relocations** reads fields from original operands/data and stores the relocations it finds. Operations reports new relocations (and how many have no target yet), unchanged, updated, withdrawn and differing findings. **Possible pointers** lists the stored relocations of the selected module and the four-byte data values that only look like addresses; filter by module and names, and double-click a row to inspect its exact field. On a possible pointer the first button reads **Make relocation** and stores it; on a struck out relocation it reads **Restore relocation**. **Strike out relocation** marks a relocation as not an address, and **Make or restore shown relocations** makes or restores every row shown. The **Relocation** tab also offers **Delete relocation**. Struck out relocations stay saved but are not emitted.

Field underlines are solid for relocations and struck through for struck out ones; a dashed underline marks an undecided record from an older project. Adjacent fields remain separately colored. A relocation with no target needs a symbol at its destination and another scan.

**Change relocation target…** moves a relocation onto another symbol or allocation while the destination address stays the same. Search across modules, or enable **Pick from listing**. Pick mode remembers the source relocation while you navigate; **Back to source** returns to it. Inspect the preview before pressing **Change relocation target**. Negative and one-past addends are allowed. This changes neither original observations, bytes nor IDs. Unknown anchors and struck out relocations cannot use this operation.

## Follow references without losing your place

X pins a query to a symbol identity or exact listing address. Contribution controls offer Incoming and Outgoing. The query stays pinned as you browse, covers the whole project and initially includes every saved state. X still types normally in search fields.

| Query | Membership |
|---|---|
| Incoming / Bound, symbol | Saved target uses that symbol ID |
| Incoming / Bound, contribution | Saved target uses its anchor or an owned symbol |
| Incoming / Resolved, address or symbol | Saved anchor plus addend reaches that address |
| Incoming / Resolved, contribution | Saved destination lies inside its exclusive extent |
| Outgoing / Owned | Saved source owner is that contribution |
| Outgoing / Touching | Four-byte source field intersects its extent |

Resolved means the saved destination, not an observed operand. Bound treats same-address identities as separate. Double-click results to select the exact source field; the context menu can visit a valid saved destination. An indirect operand links to its pointer slot, not a claimed runtime call target. Results show full counts in pages of at most 256; edits refresh membership and explain when a selected reference no longer matches.

Finish with [Check and Save](saving.md), then [Exporting objects](exporting.md). [Importing a names list](importing.md) covers naming addresses from a CSV file. Return to the [documentation index](../index.md).
