"""Native weak packages: independent source replay and rehashed contradiction controls."""
import argparse
import copy
import csv
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib
import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / "tools"))
import project_format  # noqa: E402  (derived schema and features, as the tool reads them)


def need(ok, message):
    if not ok:
        raise AssertionError(message)


def run(command, success=True):
    reply = subprocess.run(list(map(str, command)), capture_output=True, text=True, encoding="utf-8", timeout=90)
    if success:
        need(reply.returncode == 0, str(command) + "\n" + reply.stdout + reply.stderr)
    return reply


def rows(packet, family):
    with (packet / (family + ".csv")).open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream)
        return list(reader.fieldnames), list(reader)


def table(packet, family, mutate):
    header, values = rows(packet, family)
    mutate(header, values)
    with (packet / (family + ".csv")).open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=header, lineterminator="\n")
        writer.writeheader()
        writer.writerows(values)


def cell(family, key, value, index=0):
    return lambda packet: table(packet, family, lambda header, values: values[index].__setitem__(key, value))


def manifest(packet, old, new):
    path = packet / "export.toml"
    text = path.read_text(encoding="utf-8")
    need(text.count(old) == 1, "literal manifest control")
    path.write_text(text.replace(old, new), encoding="utf-8", newline="\n")


def refresh(packet, verifier):
    # Keep object and package hashes coherent. Refusal must be semantic, not a stale checksum.
    _, units = rows(packet, "units")
    hashes = {row["id"]: hashlib.sha256((packet / row["object_path"]).read_bytes()).hexdigest()
              for row in units if row["status"] == "exported"}
    table(packet, "units", lambda header, values: [row.__setitem__("sha256", hashes[row["id"]])
                                                  for row in values if row["id"] in hashes])
    for family in ("object-symbols", "relocations"):
        table(packet, family, lambda header, values: [row.__setitem__("object_sha256", hashes[row["unit"]]) for row in values])
    path = packet / "export.toml"
    text = path.read_text(encoding="utf-8")
    text = "".join(line for line in text.splitlines(keepends=True) if not line.startswith("export_id = "))
    path.write_text(text + 'export_id = "' + "0" * 64 + '"\n', encoding="utf-8", newline="\n")
    value = verifier.export_digest(packet)
    path.write_text(text + 'export_id = "' + value + '"\n', encoding="utf-8", newline="\n")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--verifier", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(args.verifier.resolve().parent))
    import verify_export as v
    import verify_weak_externals as w
    rejected = layered = source_controls = 0
    with tempfile.TemporaryDirectory(prefix="diffzilla-weak-packet-") as temporary:
        root = Path(temporary)
        fixtures = root / "fixtures"
        run([args.driver.resolve(), "--emit-fixtures", fixtures])
        expected = {"plain": ("unit",), "unused": ("unit",), "negative": ("unit",),
                    "only": ("other",), "fixed": ("unit",), "folded": ("unit-a", "unit-b"), "storage": ("module",), "views": ("owner-module",)}
        counts = {("plain", "unit"): (1, 1), ("unused", "unit"): (1, 0), ("negative", "unit"): (1, 1),
                  ("only", "other"): (1, 0), ("fixed", "unit"): (1, 0),
                  ("folded", "unit-a"): (2, 3), ("folded", "unit-b"): (1, 1), ("storage","module"):(1,0), ("views","owner-module"):(1,0)}
        originals = {str(path): path.read_bytes() for path in fixtures.rglob("*") if path.is_file()}
        def verify(case, packet, unit, success=True):
            return run([sys.executable, "-B", args.verifier.resolve(), "--project", fixtures / case / "project",
                        "--export", packet, "--image", fixtures / case / "original.exe", "--module", unit], success)
        for case, units in expected.items():
            for unit in units:
                packet = fixtures / case / "package"
                report = json.loads(verify(case, packet, unit).stdout)
                need(report["verification_version"] == 5 and report["weak_contracts"] == {
                    "declarations": counts[(case, unit)][0], "projected_references": counts[(case, unit)][1],
                    "ordinary_overrides": 0, "link_resolution": "not_run"},
                     f"source-derived weak counts/policy: {case} {unit} {report.get('weak_contracts')}")
                need(tomllib.loads((packet / "export.toml").read_text())["revision"] == 2
                     and (packet / "weak-externals-v1.csv").is_file(), "weak package tables")
        for case, unit, symbol in (("plain", "unit", "entry"), ("negative", "unit", "entry"),
                                    ("fixed", "unit", "entry"), ("folded", "unit-b", "emission:caller-b-copy")):
            packet = fixtures / case / "package"
            _, units = rows(packet, "units")
            obj = packet / next(row["object_path"] for row in units if row["id"] == unit)
            reply = run([args.cli.resolve(), "diff", "-", "--target", "package:" + str(packet),
                         "--unit", unit, "--symbol", symbol, "--rebuilt-object", obj,
                         "--image", fixtures / case / "original.exe", "--format", "json", "--fail-under", "100"])
            result = json.loads(reply.stdout)
            need(result["complete"] and result["strict_percent"] == 100 and result["image_verified"], "weak CLI self comparison")
            need(result["weak_reference_rules"] == {"version": 3, "resolver_contracts": True,
                                                    "link_resolution": False, "native_projections": True}, "source-specific policy")
        packet = fixtures / "plain/package"
        report = json.loads(run([args.cli.resolve(), "diff", "-", "--target", "package:" + str(packet),
                                 "--all", "--rebuilt-root", packet, "--format", "json", "--fail-under", "100"]).stdout)
        need(report["settings"]["weak_reference_rules"]["native_projections"] is True, "package report policy")

        def raw_weak(packet, offset, value, fmt="<I"):
            _, units = rows(packet, "units")
            obj = packet / units[0]["object_path"]
            data = bytearray(obj.read_bytes())
            cof = v.Coff(bytes(data))
            weak = next(s for s in cof.symbols if s["storage"] == 105)
            struct.pack_into(fmt, data, cof.symbol_pointer + weak["index"] * 18 + offset, value)
            obj.write_bytes(data)
        def raw_addend(packet):
            _, units = rows(packet, "units")
            obj = packet / units[0]["object_path"]
            data = bytearray(obj.read_bytes());cof = v.Coff(bytes(data))
            section = cof.sections[0]
            offset = cof.unpack("<I", section["relocs"])[0]
            struct.pack_into("<i", data, section["raw"] + offset, 1)
            obj.write_bytes(data)
        controls = [
            ("plain", "stale-marker", lambda p: manifest(p, "revision = 2\n", "revision = 2\nweak_external_version = 1\n")),
            ("plain", "older", lambda p: manifest(p, "revision = 2\n", "revision = 2\ncoff_writer_version = 9\n")),
            ("plain", "missing-table", lambda p: (p / "weak-externals-v1.csv").unlink()),
            ("plain", "missing-projections", lambda p: (p / "weak-reference-projections-v1.csv").unlink()),
            ("plain", "unknown-family", lambda p: (p / "weak-external-v2.csv").write_text("unit\n", encoding="utf-8")),
            ("plain", "part-leading-zero", lambda p: shutil.copyfile(p / "weak-externals-v1.csv", p / "weak-externals-v1-01.csv")),
            ("plain", "part-gap", lambda p: shutil.copyfile(p / "weak-externals-v1.csv", p / "weak-externals-v1-2.csv")),
            ("plain", "duplicate-declaration", lambda p: table(p, "weak-externals-v1", lambda h, r: r.append(dict(r[0])))),
            ("plain", "wrong-unit", cell("weak-externals-v1", "unit", "other")),
            ("plain", "wrong-scope", cell("weak-externals-v1", "unit_kind", "project")),
            ("plain", "wrong-native-unit", cell("weak-externals-v1", "native_unit", "other")),
            ("plain", "wrong-fallback-id", cell("weak-externals-v1", "fallback_id", "entry")),
            ("plain", "invented-weak-rva", cell("symbols", "rva", "0x2000", 2)),
            ("plain", "invented-weak-canonical", cell("symbols", "canonical_symbol", "external", 2)),
            ("plain", "projection-id", cell("relocations", "weak_projection", "missing")),
            ("plain", "projection-declaration", cell("relocations", "weak_declaration", "missing")),
            ("plain", "projection-context", cell("weak-reference-projections-v1", "context", "member")),
            ("plain", "projection-addend", cell("weak-reference-projections-v1", "addend", "1")),
            ("plain", "orphan-projection", lambda p: table(p, "weak-reference-projections-v1",
                lambda h, r: r.append(dict(r[0], projection="extra", relocation="missing")))),
            ("plain", "raw-reserved-aux", lambda p: raw_weak(p, 26, 1, "<B")),
            ("plain", "raw-aux-to-aux", lambda p: raw_weak(p, 18, 3)),
            ("plain", "raw-search", lambda p: raw_weak(p, 22, 3)),
            ("plain", "raw-addend", raw_addend),
            ("plain", "original-destination", cell("relocations", "original_destination", "0x2001")),
            ("unused", "erase-unused-claim", lambda p: table(p, "weak-externals-v1", lambda h, r: r.clear())),
            ("folded", "wrong-member-context", cell("weak-reference-projections-v1", "source", "target-a")),
        ]
        for case, label, mutate in controls:
            clone = root / ("bad-" + label)
            shutil.copytree(fixtures / case / "package", clone)
            mutate(clone);refresh(clone, v)
            need(run([args.driver.resolve(), "--check-package", clone], False).returncode == 1, label + " accepted/crashed/unexpected exception in package capture")
            refused=verify(case, clone, expected[case][0], False)
            need(refused.returncode==1 and refused.stderr.startswith("Export verification failed: ") and "Traceback" not in refused.stderr, label + " accepted or verifier failed unexpectedly")
            rejected += 1

        # Internally coherent captures are not proof of the claimed native mapping.
        for label, mutate in (
            ("coherent-search", lambda p: (raw_weak(p, 22, 3), cell("weak-externals-v1", "search", "3")(p))),
            ("canonical-addend-claim", cell("relocations", "original_addend", "1")),
        ):
            clone = root / label;shutil.copytree(fixtures / "plain/package", clone)
            mutate(clone);refresh(clone, v)
            run([args.driver.resolve(), "--check-package", clone])
            refused=verify("plain", clone, "unit", False)
            need(refused.returncode==1 and refused.stderr.startswith("Export verification failed: ") and "Traceback" not in refused.stderr, label + " escaped native evidence or failed unexpectedly")
            layered += 1
        clone = root / "erased-contract"
        shutil.copytree(fixtures / "plain/ordinary-package", clone)
        wanted = tomllib.loads((fixtures / "plain/package/export.toml").read_text())["mapping_digest"]
        before = tomllib.loads((clone / "export.toml").read_text())["mapping_digest"]
        manifest(clone, 'mapping_digest = "' + before + '"', 'mapping_digest = "' + wanted + '"')
        for family, fields in (("symbols", ["weak_declaration"]), ("relocations", ["weak_declaration", "weak_projection", "ordinary_override"])):
            table(clone, family, lambda header, values, fields=fields:
                  (header.extend(fields), [row.update({key: "" for key in fields}) for row in values]))
        for family, header in (("weak-externals-v1", w.DECL_COLUMNS), ("weak-reference-projections-v1", w.PROJECTION_COLUMNS),
                               ("weak-ordinary-overrides-v2", w.ORDINARY_COLUMNS)):
            with (clone / (family + ".csv")).open("w", encoding="utf-8", newline="") as stream:
                csv.writer(stream, lineterminator="\n").writerow(header)
        refresh(clone, v)
        run([args.driver.resolve(), "--check-package", clone])
        refused=verify("plain", clone, "unit", False)
        need(refused.returncode==1 and refused.stderr.startswith("Export verification failed: ") and "Traceback" not in refused.stderr, "erased linker obligation escaped native evidence or failed unexpectedly")
        layered += 1

        # Exercise the independent JSON/native admission rules directly.
        project = fixtures / "plain/project"
        native_manifest = project_format.derived_manifest(project)
        tables = {family: v.unique(v.rows_at(project, family, True), "id", family)
                  for family in ("contribs", "symbols", "relocs", "comparison-units", "fold-members", "fold-groups",
                                 "fold-emissions", "evidence")}
        tables["sources"] = v.unique(v.fixed_rows(project / "sources.csv"), "id", "sources")
        tables["modules"] = {node["id"]: node for node in
                             (tomllib.loads(path.read_text()) for path in (project / "modules").glob("*.toml"))}
        base = w.Contracts(v, native_manifest, tables)
        need(len(base.declarations) == len(base.projections) == 1, "native replay control")
        def detail_change(t, key, value):
            row = t["evidence"]["declaration"];data = json.loads(row["detail"]);data[key] = value
            row["detail"] = json.dumps(data, separators=(",", ":"))
        mutations = [
            lambda m, t: m.pop("required_features"),
            lambda m, t: m.__setitem__("schema_version", 2),
            lambda m, t: detail_change(t, "search", True),
            lambda m, t: detail_change(t, "search", 2.0),
            lambda m, t: detail_change(t, "search", 4),
            lambda m, t: detail_change(t, "version", True),
            lambda m, t: detail_change(t, "extra", "unknown"),
            lambda m, t: detail_change(t, "name", {"nested": 1}),
            lambda m, t: detail_change(t, "name", "bad\0name"),
            lambda m, t: detail_change(t, "unit", "Unit"),
            lambda m, t: detail_change(t, "name", "_External"),
            lambda m, t: t["evidence"]["declaration"].__setitem__("kind", "weak-external-v2"),
            lambda m, t: t["evidence"]["declaration"].__setitem__("source", "absent"),
            lambda m, t: t["evidence"]["declaration"].__setitem__("record", "0"),
            lambda m, t: t["evidence"]["declaration"].__setitem__("record", "65"),
            lambda m, t: t["symbols"]["external"].__setitem__("binding", "local"),
            lambda m, t: t["symbols"]["external"].__setitem__("rva", ""),
            lambda m, t: t["symbols"]["external"].__setitem__("absolute_value", "0"),
            lambda m, t: t["relocs"]["field"].__setitem__("state", "rejected"),
            lambda m, t: t["relocs"]["field"].__setitem__("observed_target", "0x2001"),
            lambda m, t: t["relocs"]["field"].__setitem__("source", "0x1004"),
            lambda m, t: t["evidence"]["projection"].__setitem__("detail",
                t["evidence"]["projection"]["detail"].replace('"addend":0', '"addend":1')),
            lambda m, t: t["evidence"]["declaration"].__setitem__("detail",
                t["evidence"]["declaration"]["detail"].replace('"search":2', '"search":2,"search":2')),
        ]
        for mutate in mutations:
            m, t = copy.deepcopy(native_manifest), copy.deepcopy(tables);mutate(m, t)
            try:
                w.Contracts(v, m, t)
            except AssertionError:
                source_controls += 1
            else:
                raise AssertionError("Contradictory native weak source accepted")
        need({str(path): path.read_bytes() for path in fixtures.rglob("*") if path.is_file()} == originals,
             "Verification mutated original fixture inputs")
    print(f"weak_package_workflow: nine unit reconstructions, {rejected} rehashed contradictions, "
          f"{layered} independent source-only counterexamples, {source_controls} native admission controls passed")


if __name__ == "__main__":
    main()
