# Docs style guide

These rules apply to everything under `docs/`, and to `README.md` and `CONTRIBUTING.md`. They exist so the manual is still usable as diffzilla grows. When a page breaks a rule, fix the page, or change the rule here first.

## Layers

Every fact has one home. Put it in the layer that matches the question the reader asks.

| Layer | Folder | The reader asks | Contains |
|---|---|---|---|
| Guide | `docs/manual` | How do I do this? | One task or one idea per page, written for the desktop app. |
| Reference | `docs/reference` | What does this mean? What happens? | Every behaviour a user can see or set, stated once: labels, options, states, limits, file locations, report fields, when results update. |
| Model | `docs/model` | What rule must the code follow? | Every rule, with an ID and examples, whether or not a user can see it. Inputs to the spec tests. |
| Development | `docs/development` | How does the code do it? | Threads, worker lifetimes, caches and eviction, epochs, design and test practice. |

A development page that explains how something works uses the guide shape. A page that lists build options or test targets uses the reference shape. The size limits for guides and references do not apply to development pages. Split one when it covers two subjects.

## Guides

```text
# <Topic, as a gerund: "Comparing data">     (same text as the index entry)
One or two sentences: what you can do and when you need it.
Before you start: <one line with links>       (only if needed)
<screenshot or diagram>
## <Imperative task, or "<Tab name> tab", or "<Dialog name> dialog">
Numbered steps, then what you see.
...
## From the command line                       (optional: at most three sentences and a link)
[Parent guide] · [Next guide] · [Documentation index]
```

- **Start with the result.** Do not open with "This page covers…".
- **Steps first, conditions later.** Write the path that works in the usual case. An edge case gets one sentence and a link.
- **One page, one job.** Aim for 2,000 words or fewer. A guide over 3,000 words is two guides.
- **Headings say what is under them.** Guide H2s are imperative tasks or the name of a tab, dialog or panel that the reader scans for. No bare-noun H2s such as "Data statistics".
- **Screen words only.** Use the labels on screen. Report fields, JSON names, internal state names and option flags go in the reference. The only exception is the closing command-line section.
- **No command blocks inside steps.** Command-line equivalents go in the closing section. Every option belongs to one reference page.
- **Tasks without a window.** Where the window has no step for a task, the steps give the command, because the closing section would otherwise be the whole guide. The start of the page says so. [Naming an original without names](../manual/map-without-names.md) is such a page.
- **Link instead of repeating.** If a rule is explained elsewhere, link to it. Do not repeat the index as a list of guides.
- **Say once what does not change.** One sentence per page is enough for "this changes no mapping data".

## References

```text
# <Topic> reference
One sentence of scope, and a link to the guide.
## <Thing looked up>
| **Label on screen** | `report value` | Meaning | Default |
```

- **Complete.** If a user can see it or set it, the reference says so. When you take text out of a guide, move each fact here unless another page already states it.
- **Scannable.** Use tables for menus, options, states, labels and limits. In lists, start each entry with the term in bold.
- **Grouped by what the reader looks up,** not by when the feature was written.
- **Exact names.** The label on screen in bold, the report value in code: **size unconfirmed** (`extent-unconfirmed`).
- **Size.** A reference over 5,000 words is split by what the reader looks up, for example one page per command group.
- **Procedures go to guides.** A reference states rules. If a reader must follow steps, the steps are in a guide and the reference links to it.
- **Plain summaries first.** Where a section needs model terms (proof versions, seals, predicates), open it with what the user sees and what to do, then the rules, and define the terms in the glossary.

## Model pages

- Do not split, reorder or renumber model pages. Spec tests are named after rule IDs (`rule_a14_<case>`).
- The wording pass may rephrase a rule but must not change what it requires. A change to a rule goes in the same commit as its test change.
- Length limits do not apply. Field names and the terms *observed*, *evidence* and *proof* are allowed.
- Update the rule ranges in `model/README.md` when rules are added.

## Generated text

Do not hand-edit generated blocks. In `reference/mcp.md`, the tool table (from `| Tool | Role |` up to `## Complete input schemas`), the JSON schema block, and the "N methods" / "N fixed tools" counts come from `tools/update_mcp_reference.py`. Change the adapter and run the tool. CI fails if they differ.

## Files, titles and links

- **Guide file names** are lowercase `<area>-<topic>.md`. Areas: `map-` (mapping and the editor), `compare-` (comparing objects), `linked-` (comparing linked executables), `build-` (building), `script-` (command line and automation), `project-` (project settings, saving and exporting). The name of `getting-started.md` does not change. Reference and development pages are named by subject, such as `cli.md` or `comparison-workspace.md`.
- **Renamed or split pages** leave a stub at the old path for one release, because external links point into `main`. A stub is a title, one sentence and links to the new pages.
- **Titles** match the index entry exactly.
- **Anchors.** When a heading moves or is renamed, update every link to it. Run the link check (below).
- **Glossary.** Terms live in [`reference/glossary.md`](../reference/glossary.md). A guide links a term there the first time it uses it. One concept has one name; give the other names in the glossary entry. For example, the **Objects folder** in Settings is `rebuilt_root` in `diff.toml` and `--rebuilt-root` on the command line.
- **Screen states and report values.** The [state labels table](../reference/glossary.md#states) maps every on-screen state to its report value. Guides use the screen label.

## Pictures

- Each guide has at least one picture. A guide over 1,000 words has one for each H2 with a window, tab or dialog name. Picture every dialog the steps pass through, and every state shown only by colour or a chip.
- Screenshots go in `docs/images` as PNG, named `<page>-<what>.png`. Take them offscreen with real fonts (`QT_QPA_PLATFORM=offscreen` and `QT_QPA_FONTDIR`), in the default theme, with sample data instead of a real project.
- Diagrams are SVG and must read in light and dark themes. Use a diagram for a workflow or a relation, such as the compare, fix and rebuild loop.
- Write alt text that says what the picture shows.
- Until a picture exists, list it in the page's fact ledger as needed. Do not leave placeholders in a page.

## Wording

- Use the words on screen. Menu paths are bold, with `>` between levels: **View > Details**.
- Address the reader as "you". Use the present tense and active verbs. Say who acts.
- One idea per sentence. In guides, use at most one semicolon per paragraph.
- At most two modifiers before a noun; otherwise use a relative clause. "A zero tail after a smaller rebuilt size that the object states", not "an independently established smaller rebuilt extent zero tail".
- Use *only* and *still* at most once per sentence.
- State the positive fact. Use an "X, not Y" contrast only where the reader would otherwise make that mistake.
- Contractions are fine in guides (*doesn't*, *you'll*). References and models use none.
- Spelling: British *-our* and *-re* (colour, behaviour, centre) with *-ize* endings (initialize, analyze), as in the GUI.
- One paragraph per line. No hard wrapping.
- *Says*, *shows* and *gives* are for text or data that is really on screen. Do not write "the row says why" when nothing is written.

### Words to avoid

| Avoid | Use instead |
|---|---|
| *exact*, *exactly* as an intensifier | Drop it. Keep the `exact` state, the **Exact** column, **Code exact**, **Functions exact** and "exact match". |
| *explicit*, *explicitly* | Say who does it: "that you choose", "that you enter", "saved". "Save stays explicit" → "Nothing is written until you save." |
| *evidence* (in guides) | "records", "what the object shows", "proof". Keep it in model pages and as a field name. |
| *capture*, *captured* | "read", "the inputs read", "copy". Keep it in names such as `toolchain_capture`. |
| *stays*, *remains* | "is still", "does not change", or restate the sentence positively. |
| *independent*, *independently* | "separate", "on its own", or drop it. |
| *keeps*, *keep*, *kept* | "saves", "leaves", "still shows", "does not change". Keep the button **Keep editing**. |
| *holds*, *carries* | "has", "contains", "includes", "passes on". |
| *establish*, *established* | "set", "confirm", "prove", "decide". |
| *bounded* | "limited", "up to N", "the first N". |
| *rather than* | "instead of", or two sentences. |
| *eligible* | "can be used for". |
| *admitted* | "accepted". |
| *retires* | "clears". |
| *speaks for* | "stands for", "is compared as". |
| *genuine* | "real", or drop it. |
| *authoritative* | "the copy diffzilla uses". |
| *meanwhile*, *for now* | Say when: "while it was open", "until you clear it". |
| *names* as a verb | "refers to", "gives", "is called". *Names* as a noun is fine. |
| *surfaces*, *ensures*, *leverages*, *utilizes*, *facilitates*, *robust*, *seamless* | Plain verbs: "shows", "makes sure", "uses". |
| *just*, *simply*, *actually*, *note that*, *it is important to* | Delete. |

Leave terms that are names of things unchanged: **stale** (a chip), `reviewed` (a value), **Apply name**, **Import names list…**, field names in code font.

## Moving facts between pages

A rewrite must not lose information.

1. Before rewriting, list the facts in the old text, one line each, in a fact ledger at `.local/private-docs/docs-rework/<old-page>.md`. Retain ledgers until the rewrite is reviewed.
2. Give each fact its new home: a page and heading, or an existing page that already states it.
3. Rewrite.
4. Check that every fact appears in its new home with the same meaning. A fact dropped as a duplicate points to the page that states it.
5. A second reader who did not write the new pages repeats step 4.

## Checks

- **Links:** every relative link and anchor must resolve. The rework used a small script that parses headings with GitHub's anchor rules; add it to `tools/` when the docs check moves into CI.
- **Encoding:** `python tools/check_text_encoding.py`.
- **MCP reference:** `tools/update_mcp_reference.py --check`.

[Documentation index](../index.md) · [GUI design guide](design-guide.md)
