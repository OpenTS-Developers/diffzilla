# Excluding reviewed differences in the linked exe

When you've reviewed a difference you can't or won't fix, such as a build timestamp or debug data, you can leave it out of the **Masked file** result. The **Raw file** result still counts every byte, so a masked match never claims the files are identical.

Before you start: compare a linked exe as described in [Comparing linked executables](linked-compare.md).

## Turn on PE rule masks

PE rules leave out one kind of PE metadata each, such as the COFF timestamp or the Rich header. All are off until you turn them on.

1. Choose **Options…**. The **Linked exe options** window opens.
2. Under **PE rule masks**, turn on the rules you've reviewed. Hover over a rule to see what it leaves out.
3. Open the **Headers** tab and check the table below the fields. It shows what each rule found in the original and the linked exe, how many bytes it found and applied, and any range it couldn't apply.

Each file uses its own metadata locations. Only applied ranges change the **Masked file** result. PE rules don't change symbol scores or mapping records. The [reference](../reference/linked-comparison.md#pe-rule-masks) lists every rule.

## Confirm large rules

A rule that would leave out more bytes than the project allows waits for you. The masked result leaves those bytes in until you agree.

1. On the **Headers** tab, read the sizes the banner shows.
2. Choose **Confirm displayed large-rule proposals…** and confirm.

Changing the rule clears its confirmation.

## Use listed masks

Listed masks are the masks you've saved in the project for whole files, addresses or symbols. The **Masked file** result applies the enabled ones that are valid. The **Headers** table shows each listed mask and whether it could be placed on each side. A mask on a symbol in the linked exe isn't placed until the map and objects list show where the symbol is. See [masks](../reference/comparison-workspace.md#masks) for how listed masks are added and edited.

## Compare without masks

Turn on **Ignore masks** in **Options…** to see the masked result without any exclusion. Your mask choices don't change, and the project doesn't change.

## Save the settings as project defaults

1. Make sure **Compare against** reads **Applied mapping**.
2. Choose **Compare > Set as project default**. The comparison criteria and PE rules become the shared project settings, and the input paths become this machine's settings.
3. Choose **File > Save** to write the project.

**Undo** and **Redo** share their history with the mapper. **Ignore masks** is never saved. Paths are saved relative to the project folder and the objects folder. A path on another drive may need a setting on this machine if it can't be written relative to the objects folder. Saved paths don't approve any build.

## From the command line

`--mask-rules` selects PE rules, `--mask-file` supplies listed masks and `--masks off` compares without them. See [Exclude reviewed differences](linked-command-line.md#exclude-reviewed-differences).

[Comparing linked executables](linked-compare.md) · [Finding what stops a byte-identical file](linked-todo.md) · [Documentation index](../index.md)
