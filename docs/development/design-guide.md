# GUI design guide

Use these conventions when adding a GUI window, colour or tooltip.

| What | Where |
| --- | --- |
| Tokens: spacing, row heights, radii, fonts | [`src/gui/theme.hpp`](../../src/gui/theme.hpp) |
| Colour values for each theme | [`src/gui/theme_data.cpp`](../../src/gui/theme_data.cpp) |
| How controls are drawn | [`src/gui/theme_style.cpp`](../../src/gui/theme_style.cpp) |
| Shared components | [`src/gui/diff_chrome.hpp`](../../src/gui/diff_chrome.hpp) and [`src/gui/diff_rows.hpp`](../../src/gui/diff_rows.hpp) |
| Workspace navigation | `Breadcrumb` and `PillRow` in `diff_chrome.hpp`; the four sizes in [`src/gui/diff_workspace.hpp`](../../src/gui/diff_workspace.hpp) |
| The check that enforces these rules | [`tools/check_gui_style.py`](../../tools/check_gui_style.py), run by CTest as `gui_style_rules` |

## Principles

1. **The main task is always on screen.** Someone compares functions all day. What is being compared, its score and its differences never need a click.
2. **Most of the screen is neutral.** A colour appears only when it means something, and it means one thing everywhere.
3. **Show detail on demand.** Put reasons, raw names and rare settings in tooltips, **Details** and **Options…**.
4. **A warning that needs action is never buried.** When there is nothing to report, it is not shown at all.
5. **Use text or glyphs alongside colour.** Diff rows have glyphs and chips have text.
6. **The same thing looks the same in every window.** It has the same place, the same name and the same component.
7. **The original or target is on the left, and the rebuilt or base is on the right.**

## What goes where

A diff window is laid out like this:

```text
menu bar
header    Target ↔ Base   87.50%  [stale] [incomplete]        ▲ ▼   Refresh  Build  Options…
banner    Only when something needs action. A full sentence.             [The fix…]
content   target on the left                 base on the right
status    the first fact from the status text          difference 1 of 112 · row 3 of 302
```

| Level | What belongs there | Examples |
| --- | --- | --- |
| Always visible | What is compared, the score, the differences, and anything that needs action | Header, score, diff rows, chips, banner, unsaved state, build approval, uncertain extents |
| On demand | Why something is so, and settings changed rarely | Tooltips, the rest of a status line on hover, **Options…**, **Inputs…**, **View > Details**, the theme menu |
| Debug only | Internal identifiers, hashes, generations and report dumps | **Technical details** in review dialogs, and the row details and report text under **View > Details** |

Hide a control when it can never apply in this state. Disable it when it can apply soon and the reason is visible nearby. Don't leave a control enabled if it would do nothing.

The additional diff workspace shares the existing comparison pages and their actions:

```text
menu bar  actions for the current size
header    Project > folder/object > symbol    Project | Object | Symbol | Linked exe    Build  Show in mapper  Settings
pills     needs-action messages, with a route to the fix; hidden when empty
content   collapsible object tree | current page (original left, your object right)
status    current page's status, progress and Cancel
```

The tree's visibility is remembered separately for each size. Following results updates the selection without moving keyboard focus. A warning from another size is still shown in the pill row. Use theme tokens for tree scores, the may-change dot and the changed-score marks, as for the existing comparison pages.

## Tokens

Use a named value for every colour, gap, row height, radius and font. Choose the token by what the value is for, not by its size.

```cpp
layout->setContentsMargins(ui::header_margins);
layout->setSpacing(ui::spacing_row);
view.verticalHeader()->setDefaultSectionSize(ui::result_row_height);
painter->setPen(ui::colors().text_muted);
title->setFont(ui::title_font(title->font()));
```

| Group | Tokens |
| --- | --- |
| Gaps | `spacing_tight` 2, `spacing_compact` 4, `spacing_row` 6, `spacing_group` 10, `spacing_section` 16 |
| Margins | `header_margins` across a window, `banner_margins`, `bar_margins`, `compact_margins` in a dock or small form, `cell_margins` for text above a table, `status_item_margins` in a status bar, `dialog_margins` around a setup or question dialog, `code_block_margins` inside a code block, `notice_margins` inside a notice, `section_header_margins` above a form section |
| Rows | `diff_row_height` 19, `symbol_row_height` 20, `result_row_height` 22, `control_row_height` 30 for rows with a control |
| Shape | `radius_control` 3, `radius_chip` 8, `border_width` 1 |
| Fonts | `ui_font()` 9 pt, `code_font()` 10 pt, `title_font(base)`, `bold_font(base)`, and `heading_font(base)` for the welcome page only |

Read colours from the current theme.

- When painting, read `ui::colors()` at paint time.
- For a label, call `ui::set_text_tone(label, ui::TextTone::Warning)`.
- For a table cell, use `ToneItem` or `ToneStandardItem`.

## What each colour means

| Colour | Tokens | Meaning | Examples |
| --- | --- | --- | --- |
| Neutral grey | `window`, `panel`, `text*`, `border*`, `control*` | Everything else, including results that are fine | Exact states, matched rows, ordinary buttons |
| Blue | `accent*`, `selection*`, `focus`, `link` | Where you are and what acts. Never a statement about the data | Current tab, focus ring, primary button |
| Amber | `warning*`, `coverage_unresolved`, `coverage_unconfirmed` | Uncertain, or needs action | Stale, incomplete, unknown extents, incomplete coverage, matching bytes of unconfirmed size |
| Red | `error*`, `diff_delete`, `score_low` | Failed, target only, or a low score | Build failure, a file that can't be read, removed row, score under 50% |
| Green | `diff_insert`, `score_full` | Base only, or a complete score | Added row, 100.00% |
| Light blue, a deeper blue in light themes | `diff_replace`, `score_partial` | Replaced, or a partial score | Changed instruction, score from 50% up to 100% |
| Blue ramp | `score_ramp_low`, `score_ramp_high` | Lower to higher partial scores | Objects treemap, functions bar |
| Operand hues | `diff_args` | One differing operand value, in the same hue on both sides. Also one jump destination, so an arrow can be told from its neighbours | A register that moved, the arrows of one branch |
| Violet | `field_b_*` | Operand bytes referred to in a selected listing row, and the operand they encode | The address part of an instruction |
| Syntax hues | `syntax_register`, `syntax_number`, `syntax_keyword`, `syntax_symbol` | The kind of a token in listing disassembly. They say nothing about a comparison | A register, an immediate, a `ptr` keyword |

Use operand hues distinct from the red and green used for removed and added rows.

**A theme may change the accent's hue, not what the other colours mean.** The Claude Code theme uses terracotta for `accent` and `accent_fill`, so its current tab, primary button, checks and progress bars are terracotta where other themes have blue. Terracotta sits between red and amber, so that theme limits where it goes:

- `focus` and `link` are periwinkle, because a warm ring around a field reads as invalid.
- `selection` is cool slate, because a warm row reads as removed.
- `error` leans to rose and `warning` to yellow, to leave room on either side of the accent.

`gui_theme` checks contrast and colour distinctions across the available themes.

`score_tone()` uses green for a complete 100% score. An incomplete comparison with a 100% score uses the partial-score colour. The header chip shows why a result is incomplete or why its size is unconfirmed.

Chips use four levels.

| Level | Use it when | Look |
| --- | --- | --- |
| `Error` | Something failed | Red fill and border |
| `Warning` | The result can't be relied on, or something needs action | Amber fill and border |
| `Caution` | The result stands, with a qualification | Amber text and border |
| `Info` | It is a state of this window, not of the result | Neutral border |

## Shared components

Use these instead of building a local version. Fix a problem here, not in one window.

| Component | Use it for |
| --- | --- |
| `HeaderBar` | The band under the menu bar |
| `ScoreLabel` | A comparison's strict score, the same size everywhere |
| `StatusChip` | A short lowercase state, hidden while it doesn't apply. Give it a tooltip that says why, and what to do or that nothing can be done |
| `add_step_buttons` | Previous and next difference |
| `SetupBanner` | Setup or stale state in amber, or a failure in red with `set_error`, with buttons for the fix. It ends the message with a full stop for you |
| `StatusLine` | Long status text. It shows the first segment and the rest on hover. Put counts before a `\n` and prose after it |
| `ElidedLabel` | Text that may not fit and must not widen the window. `set_elide_mode` cuts a path in the middle |
| `CodeBlock`, `paint_code_block` | A command or path to read, in the code font on a framed block. `set_superseded` mutes it and strikes it through |
| `make_section_header`, `make_section_disclosure` (in `disclosure.hpp`) | A form section: a bold title and a rule, as a plain heading or as a toggle that opens the section |
| `match_widths` | Buttons in one column or row, as wide as the widest |
| `ui::set_primary_split` | The primary button and the menu button beside it, drawn as one split button |
| `ui::set_chip` | A small button that puts a token such as `{object}` into a field |
| `ui::set_notice` | A group box drawn as a notice: an accent bar and its title inside the box |
| `OptionsWindow` | The one non-modal window for rare settings, so a change shows in the table behind it |
| `add_criteria`, `add_padding_choice` | The comparison criteria and padding policy, in the same order and with the same words |
| `configure_diff_rows`, `configure_result_table` | Table density, grid and row highlight |
| `add_column_menu` | Showing and hiding columns from the header |
| `fit_name_column`, `name_tooltip` | A name column as wide as its names, up to `name_column_max_characters`, with the whole name in the tooltip |
| `set_empty_text` | What an empty table says in its middle |
| `set_flat_text_panel` | A read-only text panel with no frame |
| `fit_text_panel` | A text panel as tall as its text, on a page that already scrolls |
| `state_label`, `state_tone`, `score_tone` | The word for a result, its colour and the colour of a score, the same in every table |
| `DiffModel`, `DiffDelegate`, `RowPositionLabel`, `add_show_bytes_action`, `incomplete_tip`, `extent_unconfirmed_tip`, `trailing_filler_tip`, `numbered_names_tip` (in `diff_rows.hpp`) | Diff rows, their place among the differences, their bytes toggle and the wording of their warnings |
| `input_stamp` | Whether rebuilt inputs changed, from names, sizes and times, without reading them |
| `number_alignment` | A table's numbers and their column title. Hex addresses are left-aligned, since they are read as names |
| `mirror_button`, `mirror_checkbox` | A menu entry for a control that lives elsewhere |
| `add_theme_menu` | The theme list in a View menu |
| `ui::set_primary` | The one button that completes this window or step |

A new header needs only a few lines:

```cpp
auto* header = new HeaderBar(central);
auto* row = new QHBoxLayout(header);
row->setContentsMargins(ui::header_margins);
row->setSpacing(ui::spacing_row);
row->addWidget(score_ = new ScoreLabel("myScore", header));
row->addWidget(stale_chip_ = new StatusChip("stale", "myStale", header));
row->addStretch();
add_step_buttons(*row, header, [this](bool forward) { step(forward); });

score_->set_score(percent, shown);
stale_chip_->setVisible(!current);
```

**Use one primary button per step.** Call `ui::set_primary` on the button that finishes the task, such as **Apply to mapping**. A `QDialogButtonBox` draws its default button as primary while the box has no enabled button set as primary. In a dialog that requires acknowledgement, choose a default that leaves the risky action unselected.

## Wording

- Use sentence case: **Show in mapper**, not **Show In Mapper**.
- End a label with `…` when it opens something that needs another choice. Use the character, not three dots.
- Say **Filter** for narrowing a list and **Choose…** for picking a file.
- Banners and tooltips are sentences with a full stop. Labels and chips aren't.
- Chips are lowercase: `stale`, `masks on`.
- Use `↔` between the two sides of a comparison and ` · ` between facts.
- Use `state_label` to display a result. For example, `extent-unconfirmed` reads **size unconfirmed** on screen. Reports and filters use the original state names.
- Count with correct plurals: `1 DLL group`, `2 entries`.

## Long runs

Show counts and a `QProgressBar` during a long comparison. Leave the previous rows visible until the new result is ready. Offer **Cancel** while the comparison runs.

## Tooltips

Add a tooltip when the meaning isn't obvious. If a better name would remove the need, rename the control instead.

1. Say what it does, then when to use it.
2. Take the meaning from `docs/manual` and confirm it in the code, never from the label alone.
3. Don't repeat the label, and don't use internal names or report IDs.
4. Add the shortcut in brackets if it has one: `Save (Ctrl+S)`.
5. Write one or two sentences. Longer text wraps by itself.

For example, the tooltip for **Relax externals**:

> Skips the storage check when one side has only an undefined reference and the other defines the target. Keep it on for object files, whose external references are undefined.

A tooltip that only says "Relaxes external references" tells the reader nothing new.

## Add a theme

A theme is data. It needs no other code, so if yours does, fix the system first.

1. In `theme_data.cpp`, copy a `Colors` table and change its values. A designated initializer that leaves a token out fails the build.
2. Add one line to `all_themes`: an id, the name for the menu, whether it is dark, and the table.
3. Run `gui_theme`. It checks the new theme for readable text (4.5:1) and visible controls (3:1) on each surface, and that diff and score colours differ.
4. Look at every window. `tests/gui_capture_tool.cpp` builds as `diffzilla_gui_capture` and takes the screenshots from synthetic fixtures. Set `DIFFZILLA_THEME=<id>` to choose the theme.

A new token needs a value in every theme and a meaning in the table above.

The choice of theme is saved in user settings under `appearance/theme`, never in a project. Switching takes effect at once in every open window.

## Platform

The style uses a `QProxyStyle` over Qt's Fusion style and a `QPalette`. The proxy draws arrows, checks and focus rings from theme tokens. Use these tokens for custom drawing.

- **File dialogs** use the system's places and search.
- **The Windows title bar** follows the theme through `DwmSetWindowAttribute`, set when a window is shown and when the theme changes.
- **Scaling** can make a child widget cover a one-pixel pen line around it. Check borders at fractional scale.

## The check

`gui_style_rules` fails on these in `src/gui`:

- colour literals outside `theme_data.cpp` and `theme.cpp`
- `setStyleSheet`
- literal margins and spacing
- literal row heights and fixed, minimum or maximum sizes
- `...` in a string

It doesn't catch everything. Column widths, one-off pixel offsets in custom painting and a token used for the wrong purpose still need a reviewer.
