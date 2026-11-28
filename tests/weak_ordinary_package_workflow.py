"""Reconstruct ordinary weak overrides independently; generated images/objects are never executed."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib

from weak_package_workflow import cell, manifest, refresh, rows, table
import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / "tools"))
import project_format  # noqa: E402  (derived schema and features, as the tool reads them)


def need(value, message):
    if not value:
        raise AssertionError(message)


def run(command, success=True):
    result = subprocess.run(list(map(str, command)), capture_output=True, text=True, encoding="utf-8",
                            errors="replace", timeout=180)
    need((result.returncode == 0) == success,
         str(command) + "\n" + str(result.returncode) + "\n" + result.stdout + result.stderr)
    return result


def origin_cell(key, value):
    def mutate(packet):
        def change(header, records):
            selected = [row for row in records if row["unit"] == "unit-a" and row["id"] == "copy:caller-a-copy:call"]
            need(len(selected) == 1, "Exact ordinary relocation control")
            selected[0][key] = value
        table(packet, "relocations", change)
    return mutate


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--driver", type=Path, required=True)
    parser.add_argument("--verifier", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--old-reader", type=Path)
    args = parser.parse_args()
    sys.path.insert(0, str(args.verifier.resolve().parent))
    import verify_export as v
    import verify_weak_externals as w

    reconstructed = rejected = layered = admission = 0
    with tempfile.TemporaryDirectory(prefix="diffzilla-ordinary-packets-") as temporary:
        root = Path(temporary)
        fixtures = root / "fixtures"
        run([args.driver.resolve(), "--work-dir", fixtures])
        ordinary_family = "weak-ordinary-overrides-v2"
        cases = {}
        counts = {
            "ordinary": (1, 0, 1), "v1": (1, 1, 0),
            "weak-occurrence": (1, 1, 0), "disabled": (1, 0, 0), "neutral": (0, 0, 2),
        }
        for name in counts:
            cases[name] = (fixtures / (name + "-project"), fixtures / (name + "-package"),
                           fixtures / "routing.exe", ("unit-a", "unit-b"))
        cases["absolute"] = (fixtures / "absolute/ordinary-project", fixtures / "absolute/ordinary-package",
                             fixtures / "absolute/original.exe", ("unit",))
        originals = {p: p.read_bytes() for p in fixtures.rglob("*") if p.is_file()}

        def verify(name, packet, unit, success=True):
            project, _, image, _ = cases[name]
            result = run([sys.executable, "-B", args.verifier.resolve(), "--project", project,
                          "--export", packet, "--image", image, "--module", unit], success)
            if not success:
                need(result.returncode == 1 and result.stderr.startswith("Export verification failed: ")
                     and "Traceback" not in result.stderr, "Semantic verification refusal: " + result.stderr)
            return result

        for name, (project, packet, image, units) in cases.items():
            package = tomllib.loads((packet / "export.toml").read_text(encoding="utf-8"))
            # A weak package always carries the declaration, projection and ordinary-override tables.
            need(package["revision"] == 2 and (packet / "weak-externals-v1.csv").is_file()
                 and (packet / (ordinary_family + ".csv")).is_file(), f"Weak tables in a weak package: {name} {package}")
            run([args.driver.resolve(), "--check-package", packet])
            for unit in units:
                reply = json.loads(verify(name, packet, unit).stdout)
                expected = (0, 0, 1) if name == "absolute" else counts[name] if unit == "unit-a" else (0, 0, 0)
                contract = {"declarations": expected[0], "projected_references": expected[1],
                            "ordinary_overrides": expected[2], "link_resolution": "not_run"}
                need(reply["weak_contracts"] == contract, "Independent scope counts: " + name + "/" + unit)
                reconstructed += 1
            header, records = rows(packet, ordinary_family)
            need(header == w.ORDINARY_COLUMNS, "Closed ordinary table header")
            need(len(records) == (1 if name == "absolute" else counts[name][2]), "Effective ordinary rows")
            symbol = "entry" if name == "absolute" else "emission:target-a-copy" if name == "disabled" else "emission:caller-a-copy"
            unit = units[0]
            _, unit_rows = rows(packet, "units")
            obj = packet / next(row["object_path"] for row in unit_rows if row["id"] == unit)
            result = json.loads(run([args.cli.resolve(), "diff", "-", "--target", "package:" + str(packet),
                                     "--unit", unit, "--symbol", symbol, "--rebuilt-object", obj,
                                     "--image", image, "--format", "json", "--fail-under", "100"]).stdout)
            need(result["complete"] and result["strict_percent"] == 100 and result["image_verified"],
                 "Public CLI package self comparison")
            need(result["weak_reference_rules"]["native_projections"] is True
                 and result["weak_reference_rules"]["link_resolution"] is False, "Conditional projection policy")

        # The aggregate still applies the normal extent/coverage gates; no 100% gate is assumed.
        packet = cases["ordinary"][1]
        aggregate = json.loads(run([args.cli.resolve(), "diff", "-", "--target", "package:" + str(packet),
                                    "--all", "--rebuilt-root", packet, "--format", "json"]).stdout)
        need(aggregate["settings"]["weak_reference_rules"]["native_projections"] is True
             and aggregate["settings"]["weak_reference_rules"]["link_resolution"] is False,
             "Version-2 aggregate projection capability")

        def raw_field(packet, weak):
            _, origins = rows(packet, "relocations")
            origin = next(row for row in origins if row["unit"] == "unit-a" and row["id"] == "copy:caller-a-copy:call")
            _, contributions = rows(packet, "contributions")
            source = next(row for row in contributions if row["unit"] == origin["unit"] and row["id"] == origin["section"])
            obj = packet / origin["object_path"]
            data = bytearray(obj.read_bytes())
            coff = v.Coff(bytes(data))
            section = coff.sections[v.integer(source["object_section"]) - 1]
            offset = v.integer(origin["offset"])
            if weak:
                primary = next(s for s in coff.symbols if s["storage"] == 105)
                matching = [section["relocs"] + n * 10 for n in range(section["nreloc"])
                            if struct.unpack_from("<I", data, section["relocs"] + n * 10)[0] == offset]
                need(len(matching) == 1, "Exact raw relocation control")
                struct.pack_into("<I", data, matching[0] + 4, primary["index"])
            else:
                struct.pack_into("<i", data, section["raw"] + offset, 1)
            obj.write_bytes(data)

        def extra_column(packet):
            def change(header, records):
                header.append("target")
                for row in records:
                    row["target"] = "invented"
            table(packet, ordinary_family, change)

        def part_gap(packet):
            source = packet / (ordinary_family + ".csv")
            (packet / (ordinary_family + "-2.csv")).write_bytes(source.read_bytes())
            source.unlink()

        def unknown_family(packet):
            (packet / "weak-ordinary-overrides-v3.csv").write_bytes((packet / (ordinary_family + ".csv")).read_bytes())

        controls = [
            ("ordinary", "stale-marker", lambda p: manifest(p, "revision = 2\n", "revision = 2\nweak_external_version = 2\n")),
            ("ordinary", "missing-table", lambda p: (p / (ordinary_family + ".csv")).unlink()),
            ("ordinary", "erased-row", lambda p: table(p, ordinary_family, lambda h, r: r.clear())),
            ("ordinary", "extra-column", extra_column),
            ("ordinary", "wrong-id", cell(ordinary_family, "override", "unknown")),
            ("ordinary", "wrong-reference", cell(ordinary_family, "reference", "recursion")),
            ("ordinary", "wrong-context", cell(ordinary_family, "context", "member")),
            ("ordinary", "wrong-source", cell(ordinary_family, "source", "target-a-copy")),
            ("ordinary", "wrong-unit-kind", cell(ordinary_family, "unit_kind", "module")),
            ("ordinary", "wrong-native-unit", cell(ordinary_family, "native_unit", "unit-b")),
            ("ordinary", "wrong-relocation", cell(ordinary_family, "relocation", "copy:target-a-copy:recursion")),
            ("ordinary", "zero-provenance", cell(ordinary_family, "provenance", "ordinary-source:0")),
            ("ordinary", "duplicate-row", lambda p: table(p, ordinary_family, lambda h, r: r.append(dict(r[0])))),
            ("ordinary", "missing-origin-tag", origin_cell("ordinary_override", "")),
            ("ordinary", "simultaneous-weak", lambda p: (origin_cell("weak_declaration", "decl")(p),
                                                       origin_cell("weak_projection", "default")(p))),
            ("ordinary", "raw-weak-target", lambda p: raw_field(p, True)),
            ("ordinary", "raw-addend", lambda p: raw_field(p, False)),
            ("ordinary", "part-gap", part_gap),
            ("ordinary", "unknown-family", unknown_family),
        ]
        for name, label, mutate in controls:
            clone = root / ("contradiction-" + label)
            shutil.copytree(cases[name][1], clone)
            mutate(clone)
            refresh(clone, v)
            native = run([args.driver.resolve(), "--check-package", clone], False)
            need(native.returncode == 1 and "Debug Assertion" not in native.stderr, "Native semantic refusal")
            verify(name, clone, cases[name][3][0], False)
            rejected += 1

        # These coherent claims require the original mapping to disprove.
        for label, mutate in (
                ("coherent-evidence-id", lambda p: (cell(ordinary_family, "override", "renamed")(p),
                                                    origin_cell("ordinary_override", "renamed")(p))),
                ("coherent-provenance", cell(ordinary_family, "provenance", "ordinary-source:15")),
                ("canonical-addend-claim", origin_cell("original_addend", "1"))):
            clone = root / label
            shutil.copytree(cases["ordinary"][1], clone)
            mutate(clone)
            refresh(clone, v)
            run([args.driver.resolve(), "--check-package", clone])
            verify("ordinary", clone, "unit-a", False)
            layered += 1

        project = cases["neutral"][0]
        native_manifest = project_format.derived_manifest(project)
        tables = {family: v.unique(v.rows_at(project, family, True), "id", family) for family in
                  ("contribs", "symbols", "relocs", "comparison-units", "fold-members", "fold-groups",
                   "fold-emissions", "evidence")}
        tables["sources"] = v.unique(v.fixed_rows(project / "sources.csv"), "id", "sources")
        tables["modules"] = {node["id"]: node for node in
                             (tomllib.loads(p.read_text(encoding="utf-8")) for p in (project / "modules").glob("*.toml"))}
        base = w.Contracts(v, native_manifest, tables)
        need(len(base.ordinary) == 2 and not base.declarations and not base.projections,
             "Ordinary-only source model")
        def detail(t, key, value):
            row = t["evidence"]["ordinary"]
            data = json.loads(row["detail"])
            data[key] = value
            row["detail"] = json.dumps(data, separators=(",", ":"))
        mutations = [
            lambda m, t: m["required_features"].__setitem__("weak-externals", 2),
            lambda m, t: m["required_features"].__setitem__("weak-externals", True),
            lambda m, t: detail(t, "version", True),
            lambda m, t: detail(t, "version", 3),
            lambda m, t: detail(t, "expression", "weak"),
            lambda m, t: detail(t, "addend", 0),
            lambda m, t: detail(t, "target", "target-a"),
            lambda m, t: detail(t, "source", 42),
            lambda m, t: detail(t, "source", "caller-b-copy"),
            lambda m, t: detail(t, "source", "target-a-copy"),
            lambda m, t: detail(t, "unit", "Unit-a"),
            lambda m, t: detail(t, "context", "canonical"),
            lambda m, t: t["evidence"]["ordinary"].__setitem__("kind", "weak-reference-v3"),
            lambda m, t: t["evidence"]["ordinary"].__setitem__("record", "0"),
            lambda m, t: t["relocs"]["call"].__setitem__("state", "rejected"),
            lambda m, t: t["relocs"]["call"].update(state="accepted", target=""),
            lambda m, t: t["relocs"]["call"].__setitem__("state", "unresolved"),
            lambda m, t: t["relocs"]["call"].__setitem__("source", "0x1004"),
            lambda m, t: t["relocs"]["call"].__setitem__("observed_target", "0x1021"),
            lambda m, t: t["relocs"]["call"].__setitem__("observed_absolute_value", "0"),
            lambda m, t: t["relocs"]["call"].__setitem__("addend", str(1 << 63)),
            lambda m, t: t["evidence"]["ordinary"].__setitem__(
                "detail", t["evidence"]["ordinary"]["detail"].replace('"version":2', '"version":2,"version":2')),
        ]
        for mutate in mutations:
            m, t = copy.deepcopy(native_manifest), copy.deepcopy(tables)
            mutate(m, t)
            try:
                w.Contracts(v, m, t)
            except AssertionError:
                admission += 1
            else:
                raise AssertionError("Invalid ordinary source model accepted")

        if args.old_reader:
            _, old_rows = rows(cases["v1"][1], "units")
            obj = cases["v1"][1] / next(row["object_path"] for row in old_rows if row["id"] == "unit-a")
            common = ["diff", "-", "--unit", "unit-a", "--symbol", "emission:caller-a-copy",
                      "--format", "json", "--fail-under", "100"]
            run([args.old_reader.resolve(), *common, "--target", "package:" + str(cases["v1"][1]),
                 "--rebuilt-object", obj])
            _, new_rows = rows(cases["ordinary"][1], "units")
            obj = cases["ordinary"][1] / next(row["object_path"] for row in new_rows if row["id"] == "unit-a")
            refused = run([args.old_reader.resolve(), *common, "--target", "package:" + str(cases["ordinary"][1]),
                           "--rebuilt-object", obj], False)
            need("weak" in (refused.stderr + refused.stdout).lower(), "Old reader version-2 package refusal")
        need({p: p.read_bytes() for p in fixtures.rglob("*") if p.is_file()} == originals,
             "Read-only verification changed original fixture inputs")
    print(f"Ordinary package workflow: {reconstructed} independent unit reconstructions, seven CLI comparisons, "
          f"{rejected} rehashed contradictions, {layered} source-only counterexamples and {admission} source controls passed")


if __name__ == "__main__":
    main()
