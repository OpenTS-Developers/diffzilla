"""Check candidate compiler writers against the pinned real-compiler observations."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import probe_compile_resources as probe


def check(program):
    profiles = (("msvc5", "vc5"), ("msvc6", "vc6"))
    count = 0
    with tempfile.TemporaryDirectory(prefix="diffzilla-resource-inventory-") as temporary:
        request = Path(temporary) / "request.json"
        for profile, short in profiles:
            summary = json.loads((probe.SOURCE / (short + "-observed.json")).read_text(encoding="utf-8"))
            for case in summary["cases"]:
                for index, row in enumerate(case["steps"]):
                    spec = row["specification"]
                    options = []
                    # These resource probes deliberately use one attached path
                    # token in each option variable. Quoting/expansion itself
                    # is covered independently by the response corpus.
                    for key, origin in (("CL", 1), ("argv", 0), ("_CL_", 2)):
                        if key == "argv":
                            tokens = [*probe.BASE, *spec["arguments"]]
                        else:
                            value = spec["environment"].get(key, "")
                            assert not any(char.isspace() for char in value)
                            tokens = [value] if value else []
                        options.extend({"value": token, "origin": origin} for token in tokens)
                    request.write_text(json.dumps({"profile": profile, "options": options}), encoding="utf-8")
                    run = subprocess.run([str(program), "--inventory-json", str(request)],
                                         capture_output=True, timeout=15)
                    if run.returncode:
                        raise AssertionError(run.stderr.decode("utf-8", errors="replace"))
                    inventory = json.loads(run.stdout)
                    expected_supported = case["id"] not in {
                        "disable-pch-last", "disable-pch-first", "multiple-sources-file"}
                    assert inventory["supported"] == expected_supported, (profile, case["id"], index, inventory)
                    writers = {item["path"] for item in inventory["resources"] if item["access"] != "read"}
                    actual = set(row["changed"])
                    assert actual <= writers, (profile, case["id"], index, "missed writers", actual - writers)
                    if row["exit_code"] == 0 and expected_supported:
                        # Unchanged writable files (e.g. a reused automatic
                        # PCH) are still possible writers. Every predicted
                        # writer must nevertheless exist in this clean case.
                        assert writers <= set(row["files"]), (profile, case["id"], index, writers - set(row["files"]))
                    if case["id"] in {"explicit-pch", "default-pch", "stale-header", "stale-nested-header",
                                      "pch-path-without-extension", "pch-debug", "incremental-pch"} and index == 1:
                        pch = [r for r in inventory["resources"] if r["kind"] == "pch"]
                        assert len(pch) == 1 and pch[0]["access"] == "read"
                    if case["id"] in {"automatic-pch", "automatic-nested-change", "automatic-default"}:
                        pch = [r for r in inventory["resources"] if r["kind"] == "pch"]
                        assert len(pch) == 1 and pch[0]["access"] == "read_write"
                    count += 1
    assert count == 114
    print("Validated compiler resource candidates against 114 recorded compiler invocations.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, required=True)
    check(parser.parse_args().inventory.resolve(strict=True))
