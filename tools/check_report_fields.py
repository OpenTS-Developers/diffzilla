"""Check that every report field the GUI reads is a name some native code writes.

The windows read native report JSON by hand-typed names. Renaming a field in a writer would leave
an empty cell or a zero score with no error, so this compares the names the readers use with the
string literals in the native sources. A name the GUI adds to a report itself is listed below.

Read only. Exit 0 when every name is accounted for, 1 otherwise.
"""
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent

# The files that read native report JSON.
READERS = (
    "src/gui/project_page.cpp",
    "src/gui/project_scores.cpp",
    "src/gui/diff_workspace.cpp",
    "src/gui/object_page.cpp",
    "src/gui/object_tree_model.cpp",
    "src/gui/linked_symbol_model.cpp",
    "src/gui/linked_import_view.cpp",
    "src/gui/linked_resource_inputs_view.cpp",
    "src/gui/linked_resource_view.cpp",
    "src/gui/linked_exe_page.cpp",
    "src/gui/match_scores.hpp",
    "src/gui/project_summary.cpp",
    "src/gui/symbol_page.cpp",
    "src/gui/row_action_delegate.hpp",
)

# Names a reader uses that no native writer spells out, each with the reason.
NOT_NATIVE = {
    "_native_row": "the scores service indexes display rows in its native frame",
    "captured_input": "the image window adds it to a row from its own capture",
    "comparison_settings": "the image window adds the settings it compared with",
    "first_bytes": "the image window adds a preview of the bytes",
    "missing_inputs": "the scores service counts the missing objects whose last scores a frame has",
    "original_image": "the image window adds the path of the image it opened",
    "source_context": "the image window adds where a row came from",
}

# Matches of the read pattern that are not field reads, each with the reason.
NOT_FIELDS: dict[str, str] = {name:"workspace QAction dictionary, not a report field" for name in (
    "workspaceMarkObjectDone", "workspaceSave", "workspaceUndo", "workspaceRedo",
    "workspaceShowMapperAction",
)} | {"Changed": "chip QObject-name suffix", "Stale": "chip QObject-name suffix"}

# A key read from a JSON object: obj["name"], .value("name", ...), .at("name"), .find("name"),
# .contains("name"), .count("name"), with or without a Qt string wrapper.
WRAPPED = r'(?:QStringLiteral\(|QLatin1String\(|QLatin1StringView\(|u8?)?"([A-Za-z_][A-Za-z0-9_]*)"'
READ = re.compile(r'(?:\[|\.(?:value|at|find|contains|count)\()\s*' + WRAPPED)
LITERAL = re.compile(r'"((?:\\.|[^"\\\n])*)"')
# Names a writer spells through a macro, such as RESOURCE_FIELD(matched_resources).
MACRO_FIELD = re.compile(r'\b[A-Z][A-Z0-9_]*_FIELD\(\s*([a-z_][a-z0-9_]*)\s*\)')
COMMENT = re.compile(r'//[^\n]*|/\*.*?\*/', re.S)


def reader_names(path):
    text = COMMENT.sub("", path.read_text(encoding="utf-8"))
    return {match.group(1) for match in READ.finditer(text)}


def native_literals():
    names = set()
    sources = [p for p in (ROOT / "src").glob("*.[ch]pp")] + list((ROOT / "include").rglob("*.hpp"))
    for path in sources:
        text = path.read_text(encoding="utf-8")
        for match in LITERAL.finditer(text):
            names.add(match.group(1))
            # A tally keyed by a state value, such as "masked-match" counted as masked_match.
            names.add(match.group(1).replace("-", "_"))
        names.update(match.group(1) for match in MACRO_FIELD.finditer(text))
    return names


def main():
    native = native_literals()
    failures = []
    # Required workspace fields stay with the engine writer that defines them.
    for writer, fields in {
        "src/diff_image_mode.cpp": ("action_required", "definition_candidates", "base_symbol_index", "referenced_in_objects", "own", "unused_own", "marked_not_in_original", "candidate_kind", "paired_with", "locate_from_previous", "data_equal_bytes", "data_compared_bytes", "difference_summary", "member_name"),
        "src/diff_object_order.cpp": ("order", "position_in_object", "position_in_original", "out_of_order", "should_come_before", "not_one_block"),
        "src/diff_image_figures.cpp": ("figures_scope", "no_pair_comdats", "no_pair_unreferenced", "measured_data", "objects", "no_pair", "not_in_any_object", "libraries", "made_by_the_linker", "changes_since_last_build", "workspace", "state_counts", "fixed_modules", "all_symbols", "position_rows", "row_metadata", "coverage_definitions", "display_state", "row_identity", "unit_complete", "object_key", "object_display"),
    }.items():
        writer_text = COMMENT.sub("", (ROOT / writer).read_text(encoding="utf-8"))
        written = {match.group(1) or match.group(2) for match in re.finditer(r'\[\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\]\s*(?:=|\+=)|\{\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*,', writer_text)}
        for field in fields:
            if field not in written:
                failures.append(f"{writer}: stopped writing {field!r}")
    stale = set(NOT_NATIVE) | set(NOT_FIELDS)
    for name in READERS:
        path = ROOT / name
        for field in sorted(reader_names(path)):
            if field in NOT_FIELDS:
                stale.discard(field)
                continue
            if field in NOT_NATIVE:
                stale.discard(field)
                if field in native:
                    failures.append(f"{name}: {field} is listed as GUI-only, but native code now writes it")
                continue
            if field not in native:
                failures.append(f"{name}: reads {field!r}, which no native source writes")
    for field in sorted(stale):
        failures.append(f"{field} is listed as GUI-only, but no reader uses it any more")
    for failure in failures:
        print(failure, file=sys.stderr)
    if failures:
        return 1
    print(f"Every report field the {len(READERS)} readers use is written natively or listed as GUI-only.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
