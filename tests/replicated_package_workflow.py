"""Exercise real replica packages; read generated images only as data."""
import argparse
import copy
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import tomllib
from replicated_package_inventory import HEADERS, verify_inventory

OBJECTS = ("single", "per-unit", "bss", "partial", "signed", "char", "real", "legacy-real", "unused",
           "alias", "alias-signed", "alias-outside", "alias-real", "alias-bss", "alias-partial",
           "alias-unused", "per-unit-alias", "alias-coalesced", "alias-coalesced-bss",
           "alias-coalesced-nohome", "alias-coalesced-real", "alias-root", "alias-root-real",
           "alias-coalesced-home-last")
WEAK = ("alias", "unused", "direct", "bss", "coalesced", "root", "search3", "context-member",
        "context-emission", "context-ordinary", "context-disabled", "context-override")

def run(command, expected=0):
    r = subprocess.run(list(map(str, command)), capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=240)
    assert expected is None or r.returncode == expected, (command, r.returncode, r.stdout, r.stderr)
    return r

def rows(root, name):
    return [r for p in sorted(root.glob(name + "*.csv"))
            for r in csv.DictReader(io.StringIO(p.read_text(encoding="utf-8")))]

def write_rows(path, header, values):
    text = io.StringIO(newline="")
    writer = csv.DictWriter(text, fieldnames=header, lineterminator="\n")
    writer.writeheader()
    writer.writerows(values)
    path.write_text(text.getvalue(), encoding="utf-8", newline="\n")

def rehash(root):
    manifest = root / "export.toml"
    text = manifest.read_bytes()
    prefix = text[:text.rfind(b"\n", 0, len(text)-1)+1]
    assert text[len(prefix):].startswith(b"export_id = ")
    digest = hashlib.sha256()
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        name = path.relative_to(root).as_posix().encode()
        value = prefix if path == manifest else path.read_bytes()
        digest.update(struct.pack("<Q", len(name)) + name + struct.pack("<Q", len(value)) + value)
    manifest.write_bytes(prefix + b'export_id = "' + digest.hexdigest().encode() + b'"\n')


def remove_home_output(out):
    group = rows(out, "replicated-groups-v1")[0]
    unit, home = group["home_unit"], group["home_symbol"]
    units = rows(out, "units")
    entry = next(r for r in units if r["id"] == unit)
    path = out / entry["object_path"]
    data = bytearray(path.read_bytes())
    joins = rows(out, "object-symbols")
    removed = next(r for r in joins if r["unit"] == unit and r["symbol"] == home)
    raw_index = int(removed["symbol_index"], 0)
    table, count = struct.unpack_from("<II", data, 8)
    at = table + 18*raw_index
    assert data[at+17] == 0  # Data home has no function auxiliary.
    del data[at:at+18]
    struct.pack_into("<I", data, 12, count-1)
    path.write_bytes(data)
    entry["sha256"] = hashlib.sha256(data).hexdigest()
    write_rows(out/"units.csv", list(units[0]), units)
    kept = []
    for join in joins:
        if join["unit"] == unit:
            if join["symbol"] == home:
                continue
            index = int(join["symbol_index"], 0)
            join["symbol_index"] = str(index-(index>raw_index))
            join["object_sha256"] = entry["sha256"]
        kept.append(join)
    write_rows(out/"object-symbols.csv", list(kept[0]), kept)
    symbols = rows(out, "symbols")
    symbols = [r for r in symbols if not (r["unit"]==unit and r["id"]==home)]
    write_rows(out/"symbols.csv", list(symbols[0]), symbols)

def corruptions(parent, package, reader, tag, weak=False):
    count = 0
    def check(change):
        nonlocal count
        out = parent / (tag + "-" + str(count))
        shutil.copytree(package, out)
        change(out)
        rehash(out)
        r = run([reader, "--capture", out], 1)
        assert "Diff" in r.stderr, r.stderr
        count += 1
    def mutate(family, column, value):
        def change(out):
            values = rows(out, family)
            assert values, family
            values[0][column] = value(values[0][column])
            write_rows(out / (family + ".csv"), list(values[0]), values)
        check(change)
    check(remove_home_output)

    for replacement in ("revision = 3\n", "revision = 2\nreplicated_definition_version = 1\n"):
        def change(out, replacement=replacement):
            path = out / "export.toml"
            text = path.read_text(encoding="utf-8")
            path.write_text(text.replace("revision = 2\n", replacement, 1), encoding="utf-8")
        check(change)
    for family in HEADERS:
        check(lambda out, family=family: (out / (family + ".csv")).unlink())
    mutate("replicated-groups-v1", "home_symbol", lambda _: "wrong-home")
    mutate("replicated-groups-v1", "data_digest", lambda _: "invalid")
    mutate("replicated-copies-v1", "rva", lambda x: hex(int(x, 0)+1))
    mutate("replicated-copies-v1", "owner_size", lambda _: "0x1")
    mutate("replicated-targets-v1", "home_owner", lambda x: x+"!")
    mutate("replicated-targets-v1", "home_unit", lambda x: x+"!")
    mutate("replicated-targets-v1", "kind", lambda _: "other")
    mutate("replicated-targets-v1", "storage", lambda _: "code")
    mutate("replicated-omissions-v1", "entity", lambda x: x+"!")
    mutate("replicated-omissions-v1", "rva", lambda x: hex(int(x, 0)+1))
    mutate("replicated-hidden-v1", "symbol", lambda x: x+"!")
    for family in ("replicated-targets-v1", "replicated-omissions-v1", "replicated-hidden-v1"):
        def duplicate(out, family=family):
            values = rows(out, family)
            write_rows(out / (family+".csv"), list(values[0]), values+[values[0]])
        check(duplicate)
    # A policy table emptied: an omitted copy has no row, or is compared.
    for family in ("replicated-omissions-v1", "replicated-hidden-v1"):
        check(lambda out, family=family: write_rows(out / (family+".csv"), HEADERS[family], []))
    if weak:
        mutate("weak-externals-v1", "fallback_id", lambda x: x+"!")
        mutate("weak-externals-v1", "search", lambda x: "3" if x=="2" else "2")
    return count

def main():
    parser = argparse.ArgumentParser()
    for name in ("objects", "weak", "reader", "cli"):
        parser.add_argument("--"+name, type=Path, required=True)
    args = parser.parse_args()
    checks = comparisons = transports = 0
    with tempfile.TemporaryDirectory(prefix="diffzilla-replica-package-") as tmp:
        root = Path(tmp)
        run([args.objects.resolve(), "--work-dir", root/"objects"])
        run([args.weak.resolve(), "--work-dir", root/"weak"])
        packets = root/"packets"
        selected = {}
        for kind, names in (("objects", OBJECTS), ("weak", WEAK)):
            for name in names:
                project = root/kind/name
                original = {p.relative_to(project):p.read_bytes() for p in project.rglob("*")
                            if p.is_file() and ".local" not in p.relative_to(project).parts}
                for mode in ("physical", "unfolded"):
                    packet = packets/(kind+"-"+name+"-"+mode)
                    # A real-origin object can't refer to a local symbol in another module.
                    code = 3 if name.startswith("context-") and (mode=="physical" or name=="context-ordinary") else 0
                    r = run([args.cli.resolve(), "export", project, "--image", project/"original.exe",
                             "--all", "--mode", mode, "--out", packet], None)
                    # A unit line whose status is blocked, as "  Folded callers  blocked   1 errors".
                    blocked = re.search(r"^  .*  blocked  ", r.stdout, re.M) is not None
                    if code:
                        assert r.returncode == 3 and blocked, (project, mode, r.returncode, r.stdout, r.stderr)
                    else:  # Every module exported; bytes no module claims stay out of every object.
                        assert r.returncode == 0 or (r.returncode == 3 and "Not complete:" in r.stdout
                                                     and not blocked), (project, mode, r.returncode, r.stdout, r.stderr)
                    manifest = tomllib.loads((packet/"export.toml").read_text(encoding="utf-8"))
                    assert manifest["format"] == "diffzilla-package" and manifest["revision"] == 2
                    captured = json.loads(run([args.reader.resolve(), "--capture", packet]).stdout)
                    assert captured["replicated_definitions"] is True
                    comparisons += len(captured["symbols"])
                    # Every copy stays defined in its own unit's object (Model D, D25).
                    exported_units = {u["id"] for u in rows(packet, "units") if u["status"] == "exported"}
                    defined = {(s["unit"], s["canonical_symbol"]) for s in rows(packet, "symbols") if s["rva"]}
                    for c in rows(packet, "replicated-copies-v1"):
                        assert c["unit"] not in exported_units or (c["unit"], c["symbol"]) in defined, (project, c)
                    if code == 0:
                        tables = {family: rows(packet, family) for family in HEADERS}
                        verify_inventory(project, tables)
                        transports += 1
                    checks += 1
                    if mode == "unfolded" and ((kind=="objects" and name=="alias-coalesced") or
                                               (kind=="weak" and name=="context-member")):
                        selected[kind] = (packet, captured)
                assert original == {p.relative_to(project):p.read_bytes() for p in project.rglob("*")
                                    if p.is_file() and ".local" not in p.relative_to(project).parts}
        packet, captured = selected["objects"]
        home = next(s for s in captured["symbols"] if s["unit"]=="a" and s["id"]=="copy-a")
        copy_b = next(s for s in captured["symbols"] if s["unit"]=="b" and s["id"]=="copy-b")
        assert home["size"]==4 and not home["view_only"] and copy_b["size"]==4
        # Module b's reference to its own copy compares as the home's, as the unit report reads it.
        entry = next(s for s in captured["symbols"] if s["unit"]=="b" and s["id"]=="entry")
        assert any(t.startswith("Replicated policy: ") and " at 0x210" in t and t.endswith(" in a")
                   for t in entry["annotations"]), entry["annotations"]
        # Partial packages retain the global census and filter actual omissions.
        for unit in ("a", "b"):
            out = packets/("partial-"+unit)
            project = root/"objects"/"alias-coalesced"
            run([args.cli.resolve(), "export", project, "--image", project/"original.exe",
                 "--module", unit, "--mode", "unfolded", "--out", out])
            run([args.reader.resolve(), "--capture", out])
            assert len(rows(out,"replicated-copies-v1"))==2
            assert len(rows(out,"replicated-omissions-v1"))==(unit=="b")
            checks += 1
        run([args.reader.resolve(), "--publish-controlled", root/"objects"/"alias-coalesced",
             root/"objects"/"alias-root", root/"objects"/"alias-coalesced"/"original.exe", packets/"controlled"])
        bad = root/"bad";bad.mkdir()
        controls = corruptions(bad, selected["objects"][0], args.reader.resolve(), "ordinary")
        controls += corruptions(bad, selected["weak"][0], args.reader.resolve(), "weak", True)
    assert checks==74 and transports==66, (checks,transports)
    print(f"Replica packages: {checks} captures, {comparisons} complete self-comparisons, "
          f"{transports} independent inventory reconstructions and {controls} malformed-package refusals passed")

if __name__=="__main__":
    main()
