# Behaviour models

These documents specify how diffzilla reads, compares and exports binaries and protects mapping projects. Use them to check the expected behaviour when changing the code or writing a test. Each rule has a stable ID and examples. Where the implementation has a limit, the model notes it beside the rule.

| Model | Rules | Subject |
|---|---|---|
| [Linked binary and mapping](binary-and-mapping.md) | A1 to A70 | PE32 layout, mapping, symbol extents and linked comparison |
| [Comparison](comparison.md) | B1 to B70 | Pairing, scores, comparison states and totals |
| [Project safety](project-safety.md) | C1 to C60 | Save, reload, undo, export, build approval and agent drafts |
| [Replicated definitions](replicated.md) | D1 to D26 | Evidence for groups, policy review and comparison |

## Test names

The spec tests refer to rule IDs in their names and comments. For example, `rule_a14_<case>` refers to A14. Several tests can cover the same rule. Use the existing IDs when updating a rule or its tests.
