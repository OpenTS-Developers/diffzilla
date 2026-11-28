"""Image mode (Mode B): rebuilt objects paired project-wide against the original image.

Builds the reviewed synthetic workspace, exports its objects, and compares them
in image mode: everything pairs and matches before any change. Moving a mapped
function to another module is an ownership disagreement with a suggested move.
A COMDAT copy is only
"defined elsewhere"; a renamed mapping leaves the rebuilt symbol unpaired and the mapped name
"not built"; a
single archive input pairs without ownership; a project with names and no modules pairs by\nname and writes nothing. The PE is never executed.
"""
import argparse
import json
from pathlib import Path
import shutil
import struct
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))
from support.native_model import by_name, canonical_bytes, model, section_at
from support.native_setup import Runner, prepare_workspace


def archive(members):
    """Minimal COFF archive: '!<arch>' and plain members, no linker index."""
    out = bytearray(b"!<arch>\n")
    for name, data in members:
        header = f"{name + '/':<16}{0:<12}{0:<6}{0:<6}{'100666':<8}{len(data):<10}`\n".encode("ascii")
        assert len(header) == 60
        out += header + data + (b"\n" if len(data) % 2 else b"")
    return bytes(out)


def as_comdat(raw, name):
    """Mark the section defining NAME as a pick-any COMDAT in a copy of the object."""
    raw = bytearray(raw)
    sections, = struct.unpack_from("<H", raw, 2)
    table, count = struct.unpack_from("<II", raw, 8)
    optional, = struct.unpack_from("<H", raw, 16)
    strings = table + 18 * count
    def symbol_name(entry):
        short = raw[entry:entry + 8]
        if short[:4] == b"\0\0\0\0":
            start = strings + struct.unpack_from("<I", short, 4)[0]
            return bytes(raw[start:raw.index(0, start)]).decode()
        return bytes(short).rstrip(b"\0").decode()
    index = 0
    while index < count:
        entry = table + 18 * index
        if symbol_name(entry) == name:
            number, = struct.unpack_from("<h", raw, entry + 12)
            break
        index += 1 + raw[entry + 17]
    else:
        raise ValueError("No such symbol")
    header = 20 + optional + 40 * (number - 1)
    assert 0 < number <= sections
    flags, = struct.unpack_from("<I", raw, header + 36)
    struct.pack_into("<I", raw, header + 36, flags | 0x1000)
    index = 0
    while index < count:
        entry = table + 18 * index
        aux = raw[entry + 17]
        section, = struct.unpack_from("<h", raw, entry + 12)
        if section == number and raw[entry + 16] == 3 and aux:  # The section symbol's definition record.
            raw[entry + 18 + 14] = 2  # IMAGE_COMDAT_SELECT_ANY
        index += 1 + aux
    return bytes(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-image-mode-") as directory:
        runner = prepare_workspace(args.cli.resolve(), Path(directory) / "work", "Ready")
        output = runner.workspace / "output" / "image-mode"
        runner.export(runner.project, "--image", runner.image, "--all", "--out", output)
        objects = output / "objects"
        assert {p.name for p in objects.glob("*.obj")} >= {"workshop.obj", "storage.obj"}, list(objects.iterdir())

        def image_report(*inputs, expected=0):
            return json.loads(runner.run("diff", runner.project, "--image", runner.image, "--mode", "image",
                                         *inputs, "--format", "json", expected=expected).stdout)

        report = image_report("--rebuilt-root", objects)
        summary = report["summary"]
        assert report["schema"] == "diffzilla.image-report" and report["schema_version"] == 12 and summary["inputs"] >= 2, summary
        assert summary["paired"] == summary["base_symbols"] - summary["numbered"] > 0, summary
        assert summary["matched"] + summary["extent_unconfirmed"] + summary["bytes_match"] == summary["paired"], report["symbols"]
        assert all(r["strict_percent"] == 100 and r["state"] in (("matched",) if r["extent_confirmed"] else ("extent-unconfirmed", "bytes-match")) for r in report["symbols"] if r["symbol_id"]), report["symbols"]
        assert summary["ownership_disagreements"] == summary["not_built"] == summary["unpaired"] == 0, summary
        modules = {row["path"]: row["module_id"] for row in report["inputs"]}
        value = model(runner.project)
        workshop, storage = (by_name(value["modules"], name)["id"] for name in ("Workshop", "Storage"))
        assert modules["workshop.obj"] == workshop and modules["storage.obj"] == storage, modules
        controls = 1

        # Observed equality with uncertain extents is not fully matched coverage.
        overview = report["overview"]
        assert report["capabilities"]["image_overview"], report["capabilities"]
        assert sum(r["size"] for r in overview) == sum(summary["overview_bytes"].values()), summary["overview_bytes"]
        state_at = lambda rva: next(r["state"] for r in overview if r["rva"] <= rva < r["rva"] + r["size"])
        for name, address in (("_demo_helper",0x1040),("_demo_main",0x1000)):
            compared = next(r for r in report["symbols"] if r["name"] == name)
            assert state_at(address) == ("matched" if compared["extent_confirmed"] else "differing"), (compared,overview)
        assert state_at(0x1200) == "unmapped", overview
        assert all(r["rva"] + r["size"] <= n["rva"] for r, n in zip(overview, overview[1:])), "Overlapping overview"
        assert {r["pairing_rule"] for r in report["symbols"] if r["symbol_id"]} == {"exact"}, report["symbols"]
        controls += 1

        # Text output and option refusals.
        text = runner.run("diff", runner.project, "--image", runner.image, "--mode", "image",
                          "--rebuilt-root", objects).stdout
        assert text.startswith("Image mode: ") and "0 ownership disagreements" in text, text
        for extra in (["--symbol", "_demo_main", "--rebuilt-root", objects], ["--rebuilt-root", objects, "--all"],
                      ["--rebuilt-root", objects, "--rebuilt-object", objects / "workshop.obj"], []):
            runner.run("diff", runner.project, "--image", runner.image, "--mode", "image", *extra, expected=2)
        runner.run("diff", runner.project, "--image", runner.image, "--mode", "linked", "--rebuilt-root", objects,
                   expected=2)
        controls += 5

        # Move one function's contribution to the other module.
        helper = by_name(value["symbols"], "_demo_helper")
        contribution = helper["contribution"]
        assert sum(row["contribution"] == contribution for row in value["symbols"]) == 1, "Shared contribution"
        runner.edit([{"op": "contribution", "id": contribution, "module": storage}], "Misplace helper")
        report = image_report("--rebuilt-root", objects)
        row = next(r for r in report["symbols"] if r["name"] == "_demo_helper")
        assert row["module_id"] == storage and row["strict_percent"] == 100, row
        assert row["state"] in (("matched",) if row["extent_confirmed"] else ("extent-unconfirmed", "bytes-match")), row
        assert row["ownership"] == {"finding": "ownership-disagreement", "suggested_module": workshop}, row
        assert report["summary"]["ownership_disagreements"] == 1, report["summary"]
        assert report["not_built"] == [], "Another object defines it: misplaced, not unbuilt"
        text = runner.run("diff", runner.project, "--image", runner.image, "--mode", "image",
                          "--rebuilt-root", objects).stdout
        assert f"ownership _demo_helper in workshop.obj: mapped in {storage}, move to {workshop}" in text, text
        controls += 2

        # The same misplacement in COMDAT storage is shared code, never a move.
        comdat = runner.workspace / "output" / "image-mode-comdat"
        shutil.copytree(objects, comdat)
        (comdat / "workshop.obj").write_bytes(as_comdat((objects / "workshop.obj").read_bytes(), "_demo_helper"))
        report = image_report("--rebuilt-root", comdat)
        row = next(r for r in report["symbols"] if r["name"] == "_demo_helper" and r["input"] == "workshop.obj")
        assert row["comdat"] and row["ownership"] == {"finding": "defined-elsewhere"}, row
        assert report["summary"]["ownership_disagreements"] == 0, report["summary"]
        controls += 1

        # A renamed mapping leaves the rebuilt definition unpaired.
        runner.edit([{"op": "symbol", "id": by_name(value["symbols"], "_demo_magic")["id"], "name": "_demo_magic2"}],
                    "Rename magic")
        report = image_report("--rebuilt-root", objects, expected=3)
        row = next(r for r in report["symbols"] if r["name"] == "_demo_magic")
        assert row["state"] == "unpaired" and row["symbol_id"] is None, row
        missing = {s["name"] for e in report["not_built"] for s in e["symbols"]}
        assert "_demo_magic2" in missing, missing
        controls += 1

        # Locate ranks the renamed mapped function for the unpaired rebuilt one.
        runner.edit([{"op": "symbol", "id": helper["id"], "name": "_old_helper"}], "Rename helper")
        report = image_report("--rebuilt-root", objects, "--locate", expected=3)
        assert report["capabilities"]["locate"] and report["locate_minimum_similarity"] == 50, report["capabilities"]
        row = next(r for r in report["symbols"] if r["name"] == "_demo_helper")
        assert row["state"] == "unpaired" and row["locate"], row
        best = row["locate"][0]
        assert best["kind"] == "mapped" and best["symbol_id"] == helper["id"] and best["similarity"] == 100, best
        assert best["strict_percent"] is not None and not best["tied"], best
        assert "locate" not in next(r for r in report["symbols"] if r["name"] == "_demo_magic"), "Data is never located"
        text = runner.run("diff", runner.project, "--image", runner.image, "--mode", "image", "--locate",
                          "--rebuilt-root", objects, expected=3).stdout
        assert "locate _demo_helper: _old_helper at rva 0x1040, 100.0% similar" in text, text
        runner.run("diff", runner.project, "--image", runner.image, "--locate", "--all", "--rebuilt-root", objects,
                   expected=2)
        controls += 2

        # A reviewed manual pair names the rebuilt spelling: it pairs and matches.
        pairs = runner.project / "diff" / "pairs.csv"
        pairs.parent.mkdir(exist_ok=True)
        pairs.write_text(f"id,unit,target,base_symbol\npair-1,{workshop},{helper['id']},_demo_helper\n",
                         encoding="utf-8", newline="\n")
        report = image_report("--rebuilt-root", objects, expected=3)  # _demo_magic stays unpaired.
        row = next(r for r in report["symbols"] if r["name"] == "_demo_helper")
        assert row["pairing_rule"] == "saved" and row["symbol_id"] == helper["id"] and row["strict_percent"] == 100, row
        assert row["state"] in (("matched",) if row["extent_confirmed"] else ("extent-unconfirmed", "bytes-match")), row
        pairs.unlink()
        controls += 1

        # Anonymous-namespace hashes differ per build; the normalized key pairs them.
        anonymous = "?mg@?A0x1234abcd@@3HA"
        runner.edit([{"op": "symbol", "id": by_name(value["symbols"], "_demo_magic")["id"], "name": anonymous}],
                    "Anonymous magic")
        rebuilt = runner.workspace / "output" / "image-mode-anonymous"
        runner.export(runner.project, "--image", runner.image, "--all", "--out", rebuilt)
        storage_object = rebuilt / "objects" / "storage.obj"
        raw = storage_object.read_bytes()
        assert raw.count(b"?A0x1234abcd") == 1, "Exported spelling"
        storage_object.write_bytes(raw.replace(b"?A0x1234abcd", b"?A0x9999ffff"))
        report = image_report("--rebuilt-root", rebuilt / "objects")
        row = next(r for r in report["symbols"] if r["name"] == "?mg@?A0x9999ffff@@3HA")
        assert row["pairing_rule"] == "msvc-anonymous" and row["strict_percent"] == 100, row
        assert row["state"] in (("matched",) if row["extent_confirmed"] else ("extent-unconfirmed", "bytes-match")), row
        controls += 1

        # Without mapped functions, Locate finds the code in unowned executable storage.
        bare = prepare_workspace(args.cli.resolve(), Path(directory) / "bare", "Modules")
        report = json.loads(bare.run("diff", bare.project, "--image", bare.image, "--mode", "image", "--locate",
                                     "--rebuilt-root", objects, "--format", "json", expected=3).stdout)
        found = {r["name"]: r["locate"][0] for r in report["symbols"] if r.get("locate")}
        for name, rva in (("_demo_main", 0x1000), ("_demo_helper", 0x1040), ("_demo_switch", 0x1100)):
            assert found[name]["kind"] == "unmapped" and found[name]["rva"] == rva, (name, found.get(name))
        assert found["_demo_helper"]["similarity"] == 100 and found["_demo_helper"]["size"] == 0xC, found
        controls += 1

        # A mapped function known only by name and address takes the rebuilt
        # size as a provisional extent when the dropped tail is fill.
        value = model(bare.project)
        bare.edit([{"op": "contribution", "id": "bare-code", "add": True,
                    "module": by_name(value["modules"], "Workshop")["id"],
                    "section": section_at(value, 0x1040, 0x1100)["id"], "rva": 0x1040, "size": 0xC0, "kind": "code"},
                   {"op": "symbol", "id": "bare-helper", "add": True, "name": "_demo_helper", "contribution": "bare-code",
                    "rva": 0x1040, "binding": "external", "kind": "function"},
                   {"op": "contribution", "id": "bare-data", "add": True,
                    "module": by_name(value["modules"], "Storage")["id"],
                    "section": section_at(value, 0x4000, 0x4044)["id"], "rva": 0x4000, "size": 0x44, "kind": "data"},
                   {"op": "symbol", "id": "bare-array", "add": True, "name": "_demo_array", "contribution": "bare-data",
                    "rva": 0x4000, "binding": "external", "kind": "data", "size": 0x40},
                   {"op": "symbol", "id": "bare-next", "add": True, "name": "_demo_next", "contribution": "bare-data",
                    "rva": 0x4040, "binding": "external", "kind": "data", "size": 4}], "Name helper only")
        report = json.loads(bare.run("diff", bare.project, "--image", bare.image, "--mode", "image",
                                     "--rebuilt-root", objects, "--format", "json", expected=3).stdout)
        row = next(r for r in report["symbols"] if r["name"] == "_demo_helper")
        assert row["extent"] == "provisional" and row["target_bytes"] == row["base_bytes"] == 0xC, row
        assert report["summary"]["provisional_extents"] == 1, report["summary"]
        controls += 1

        # Unreviewed absolute operands become observed references named by the
        # mapped data they point at; they explain the difference, never match.
        assert row["observed_references"] == 2 and row["state"] == "differing", row
        assert [(o["offset"], o["type"], o["target_symbol_id"], o["addend"]) for o in row["observed"]] == [
            (1, "dir32", "bare-array", 0), (7, "dir32", "bare-next", 0)], row["observed"]
        assert report["summary"]["observed_references"] == 2, report["summary"]
        controls += 1

        # Names only: a project with named symbols and no modules pairs your objects by exact name and scores
        # them without writing anything, and the single-symbol comparison scores what the image row scores.
        names = Runner(args.cli.resolve(), runner.workspace, project_name="names-project")
        names.run("new", names.project, "--image", names.image, "--name", "Names only")
        names.edit([{"op": "symbol", "id": f"named-{name}", "add": True, "name": name, "rva": rva,
                     "binding": "external", "kind": "function"}
                    for name, rva in (("_demo_main", 0x1000), ("_demo_helper", 0x1040), ("_demo_switch", 0x1100))],
                   "Names only")
        before = canonical_bytes(names.project)
        report = json.loads(names.run("diff", names.project, "--image", names.image, "--mode", "image",
                                      "--rebuilt-root", objects, "--format", "json", expected={0, 3}).stdout)
        rows = {r["name"]: r for r in report["symbols"] if r.get("no_module")}
        assert set(rows) == {"_demo_main", "_demo_helper", "_demo_switch"}, report["symbols"]
        assert all(r["state"] != "incomplete" and r["strict_percent"] is not None and r["module_id"] is None
                   and r["ownership"] == {"finding": "not-owned"} for r in rows.values()), rows
        assert report["summary"]["not_owned"] == 3 and report["summary"]["incomplete"] == 0, report["summary"]
        for name, row in rows.items():
            single = json.loads(names.run("diff", names.project, "--image", names.image, "--symbol", name,
                                          "--rebuilt-object", objects / row["input"], "--format", "json",
                                          expected={0, 3}).stdout)
            assert single["no_module"] and single["unit_id"] is None, single
            assert single["strict_percent"] == row["strict_percent"] and single["extent"] == row["extent"], (single, row)
        text = names.run("diff", names.project, "--image", names.image, "--mode", "image", "--rebuilt-root", objects,
                         expected={0, 3}).stdout
        assert "No module owns 3 symbols paired by name; the mapping is unchanged." in text, text
        assert canonical_bytes(names.project) == before, "A comparison wrote to the project"
        controls += 1

        # One archive input pairs without module ownership; unreadable inputs are reported.
        library = runner.workspace / "output" / "rebuilt.lib"
        library.write_bytes(archive([("workshop.obj", (objects / "workshop.obj").read_bytes())]))
        # An unowned external proves linkage; the switch keeps its original ownership.
        runner.edit([{"op": "symbol", "id": by_name(model(runner.project)["symbols"], "_demo_main")["id"],
                      "contribution": ""}], "Synthetic library linkage witness")
        report = image_report("--rebuilt-object", library, expected=3)
        assert report["inputs"][0]["member_identity"] and report["inputs"][0]["module_id"] is None, report["inputs"]
        row = next(r for r in report["symbols"] if r["name"] == "_demo_switch")
        assert row["strict_percent"] == 100 and "ownership" not in row, row
        assert row["state"] in (("matched",) if row["extent_confirmed"] else ("extent-unconfirmed", "bytes-match")), row
        broken = runner.workspace / "output" / "broken"
        shutil.copytree(objects, broken)
        (broken / "junk.obj").write_bytes(b"not an object")
        report = image_report("--rebuilt-root", broken, expected=1)  # An unreadable input object.
        assert [r["path"] for r in report["rejected_inputs"]] == ["junk.obj"], report["rejected_inputs"]
        controls += 2
    print(f"Image mode: project-wide pairing, ownership and not-built findings; {controls} controls passed")


if __name__ == "__main__":
    main()
