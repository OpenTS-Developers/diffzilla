# How scores work

A comparison gives a percentage and, sometimes, a chip that says the percentage may change. Most surprises come from a few rules: padding, compiler-numbered names and symbol sizes. The full rules are in the [comparison scores reference](../reference/comparison-scores.md).

![The Symbol page shows the score in its header, with a may change chip when the score isn't final.](../images/comparison-symbol.png)

## Strict and code-only scores

Each comparison has two scores:

- **Match** is the strict score. It compares everything the enabled criteria cover.
- **Match, excusing mapping** is the code-only score. It also excuses differences that a mapping reference could explain arithmetically. Such a cause is a suggestion to review, not proof that the mapping or the source is right.

For code, the score works like [objdiff](../reference/glossary.md#objdiff)'s fuzzy match. It's inspired by objdiff, but its percentages aren't a copy of objdiff's. For data, it's the share of equal bytes, compared by position. A relocated word compares as a reference to a symbol, not as raw bytes.

The display never rounds an imperfect result up to 100%. Reports and threshold checks use the unrounded values.

## Choose the criteria

The checkboxes in **Options…** set what two relocated fields must agree on.

| Checkbox | Two relocations match when |
|---|---|
| **Relocation target name** | Both use the same raw linkage name. |
| **Mapped address** | Both resolve to the same address in the original, through the mapping. |
| **Data value** | Both targets have the same value. |
| **Addend** | Both use the same addend. |
| **Section** | Both targets have the same kind of storage. |
| **Relocation type** | Both use the same COFF relocation type, such as DIR32 or REL32. |
| **Relax externals** | Skips the **Section** check when one side has only an undefined reference and the other defines the target. |

The first three are under **Relocations match by**, the rest under **And must also match in**. Checkbox changes apply only to this page until you choose **Compare > Set as project default**. **Use project defaults** goes back to the saved settings. More detail is in [Criteria](../reference/comparison-scores.md#criteria).

## What a may change chip means

A **may change** chip says the score isn't final. Its tooltip lists every reason.

| Chip | Meaning |
|---|---|
| **comparison unfinished** | Unsupported input, missing bytes, an instruction that couldn't be decoded, or a work limit stopped the comparison. Don't rely on the score yet. |
| **size unconfirmed** | One side doesn't state where the symbol ends. A high score doesn't show the size is right. See [Sizes settled by layout](#sizes-settled-by-layout). |
| **trailing padding** | Every difference is `nop` rows past the end of your function, inside a size recorded for this symbol. A recorded size is used as it is, so they count against the score. |
| **only numbered names differ** | Every difference is between compiler-numbered names such as `$T43391` whose data differs or couldn't be read. See [Numbered names](#numbered-names). |

## How rows line up

Rows pair through the same steps objdiff uses: by opcode, with the fewest inserted and removed instructions. When an added or removed row could go in several places at the same cost, it goes where the most rows pair with an identical one, as long as that scores better. This can also explain a difference between diffzilla's score and objdiff's.

Instructions compare by their decoded operands, not by their text. A switch table entry or a jump to an address inside the same function compares by the row it reaches, like a branch. So a shifted instruction can still match when it reaches the same paired row.

Two large functions with little in common can run out of work. Their rows are then paired by position and the comparison is marked unfinished.

## Padding after a symbol

Compilers pad between functions, so a function whose size nothing states can seem to end in bytes that aren't the function. diffzilla leaves out trailing `CC`, `90` and `00` bytes, down to whichever side's code ends later. For example, a 0x20-byte function followed by 12 `CC` bytes compares as 0x20 bytes against a rebuilt body of 0x20, and as 0x24 against a rebuilt body of 0x24.

Your object's data works the same way, up to the size the mapping states. A recorded size is used as it is, and bytes a reference points into are never left out. These rows still read **size unconfirmed**, because leaving padding out doesn't prove where the symbol ends. Every page of the workspace and every report treat padding the same way; the rules are in [Padding](../reference/comparison-scores.md#padding).

### Choose a padding policy

The padding selector in **Options…** sets how padding is scored:

- **Ignore**, the default, scores content without padding that the inputs declare on their own.
- **Report layout findings** does the same and reports padding differences as layout findings.
- **Include padding** scores every byte that was read, like objdiff.

**Show padding** shows the padding rows without changing scores or the mapping; padding is dimmed in the data views. When the content score and the score of every byte differ, the Symbol page shows both. Changes apply to this page until you choose **Set as project default**.

## Numbered names

Compilers number the names of literals, temporaries, exception cleanups and static guards, such as `$T43391`, `$SG77`, `$L51` or `?$S12@?1??f@@YAXXZ@4EA`. Every build renumbers them, so diffzilla pairs these names by what refers to them instead of by number. For example, a function that pushes `$T21147` in the original and `$T21056` in your object pairs those two, and they show as one row; the row's tooltip shows the rebuilt number.

A reference to a numbered name matches when the data it points at matches, over the width the instruction reads. So a function can read 100% while the rest of that data differs. The Project and Object pages follow these links further and compare the whole numbered definition. Their rows read, for example, **matched via 2 references** or **differs at +0x14, via 2 references**, and a function can read 100% beside a row that says it differs; that row's tooltip says why. The rules, and every row label, are in [Numbered names](../reference/comparison-scores.md#numbered-names).

## References into a reviewed data view

A reviewed data view is part of its owner, so a reference to the view matches a reference to the owner at the same place. For example, a view at offset 0x3c of `gNames` and `gNames+0x3c` are the same bytes, whichever one each side uses.

## Sizes settled by layout

A size can be a guess: the object doesn't say where a symbol ends, or the mapping's end was inferred. Such a row reads **size unconfirmed**, even at 100%, because the score covers only the bytes inside the guess. The Project and Object pages check each one against what comes next in the original.

For example, a function with no recorded size is 0x3e bytes on both sides, and its last byte isn't fill. In the original, two `CC` bytes follow it, and the next function starts at the next 16-byte boundary, the alignment of its section. The layout settles the size, and the row reads as matched. Settling a size changes no score.

In a project with a Watcom compiler, the original's own code can also settle the size of a function. See [Sizes settled by the original's code](../reference/comparison-scores.md#sizes-settled-by-the-originals-code).

What doesn't fit, such as a symbol that overlaps the next one or a gap too big for the alignment, is a layout finding: mapping work, and nothing is changed for it. On the Project page's **All symbols** tab, choose **Gaps and overlaps in the mapping (N)** in the state box to list them; each row's tooltip gives the amount and the neighbouring symbol. The rules are in [Sizes settled by layout](../reference/comparison-scores.md#sizes-settled-by-layout).

## From the command line

Reports give the same scores, with the report values listed in the [comparison scores reference](../reference/comparison-scores.md). `--padding objdiff` is **Include padding**. See [The diff command](../reference/diff-command.md).

[Comparing objects and symbols](compare-objects.md) · [Reading a symbol comparison](compare-symbols.md) · [Documentation index](../index.md)
