"""The MCP text summary must state the native image figure scope."""
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "mcp"))
from diffzilla_mcp.server import compact_summary


def report(scope, complete, count):
    return {"schema": "diffzilla.image-report", "schema_version": 12,
            "summary": {"figures_scope": scope, "not_in_any_object": {"complete": complete, "count": count}}}


for scope, complete, count, shown in (
    ("selected-inputs", False, None, "not counted"),
    ("selected-inputs", True, 0, "not counted"),
    ("project", False, None, "not counted"),
    ("project", False, 0, "not counted"),
    ("project", True, 0, 0),
    ("project", True, 4, 4),
):
    value = report(scope, complete, count)
    expected = 'job.results: ' + json.dumps({"entries_returned": 1, "figures_scope": scope,
                                            "not_in_any_object": shown}, separators=(",", ":"))
    actual = compact_summary("job.results", {"entries": [{"kind": "diff_summary", "value": value}]})
    assert actual == expected, (actual, expected)
value = report("project", True, 4)
value["summary"].update(unused_library_members=2, ambiguous_library_members=1)
assert compact_summary("image.report", value) == 'image.report: {"figures_scope":"project","not_in_any_object":4,"unused_library_members":2,"ambiguous_library_members":1}'
assert compact_summary("job.results", {"entries": [{"kind": "diff_summary", "value": {"schema": "diffzilla.diff-report"}}]}) == 'job.results: {"entries_returned":1}'
# A project that accepts no changes says why in the text: the first journal file that did not load.
opened = compact_summary("project.open", {"project": "p", "mutation_frozen": True, "journal_problems": [
    {"file": ".local/diffzilla/service/operations/a.json", "operation_id": "op", "reason": "unreadable"}, {"file": "b", "reason": "c"}]})
assert opened == ('project.open: {"project":"p","mutation_frozen":true,'
                  '"journal_problem":".local/diffzilla/service/operations/a.json: unreadable","journal_problem_count":2}'), opened
print("mcp_image_scope_summary: 9 literal cases passed")
