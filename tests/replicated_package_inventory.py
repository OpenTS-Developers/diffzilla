"""Independent fixture oracle for the replicated policy a package carries.

Objects keep every copy in its real module (Model D, D25). The package says what the adopted policy changes in a
comparison: where a reference to a copy or placed alias goes, which rows are omitted, and which definitions the
comparison leaves out. This rebuilds those facts from the mapping files alone. It is not a package loader or a proof
of runtime equivalence. Generated inputs are never run.
"""
import copy
import csv
import io
import json
from pathlib import Path
import tomllib


HEADERS = {
    "replicated-groups-v1": "id review policy linkage home_copy home_symbol home_unit home_owner home_rva size storage data_digest lifecycle_digest comparison_digest provenance address_identity initialization destruction runtime_scope",
    "replicated-copies-v1": "id group symbol native_unit unit_kind module unit owner owner_rva owner_size section alignment rva size storage name binding provenance",
    "replicated-targets-v1": "symbol group kind name output_symbol home_unit home_owner storage home_rva",
    "replicated-omissions-v1": "unit entity group role reference code name owner section module rva size reason",
    "replicated-hidden-v1": "unit symbol original",
}
HEADERS = {key: value.split() for key, value in HEADERS.items()}


def native_rows(root, pattern):
    return [r for p in sorted(root.glob(pattern))
            for r in csv.DictReader(io.StringIO(p.read_text(encoding="utf-8")))]


def load_inventory(root):
    tables = {}
    for name, expected in HEADERS.items():
        text = (root / ".local" / "replica-inventory" / (name + ".csv")).read_text(encoding="utf-8")
        table = list(csv.reader(io.StringIO(text)))
        assert table[0] == expected and all(len(r) == len(expected) for r in table[1:])
        assert all(len(line.encode("utf-8")) < 4096 for line in text.splitlines())
        tables[name] = [dict(zip(expected, row)) for row in table[1:]]
    return tables


def verify_inventory(root, tables=None):
    root = Path(root)
    if tables is None:
        tables = load_inventory(root)
    assert set(tables) == set(HEADERS)
    symbols = {r["id"]: r for r in native_rows(root, "symbols/*.csv")}
    owners = {r["id"]: r for r in native_rows(root, "contribs/*.csv")}
    modules = {m["id"]: m for m in (tomllib.loads(p.read_text(encoding="utf-8")) for p in root.glob("modules/*.toml"))}
    evidence = {r["id"]: r for r in native_rows(root, "evidence/*.csv")}
    # These fixtures have no lifecycle roles; a role would need its own omitted rows here.
    assert not any(r["kind"] == "replicated-role-v1" for r in evidence.values()), "Oracle fixture has roles"
    copies = {r["id"]: (r, json.loads(r["detail"])) for r in evidence.values()
              if r["kind"] == "replicated-copy-v1"}
    groups = {r["id"]: json.loads(r["detail"]) for r in evidence.values()
              if r["kind"] == "replicated-definition-v1"}
    placements = {r["id"]: (r, json.loads(r["detail"])) for r in evidence.values()
                  if r["kind"] == "replicated-policy-alias-v1"}
    expected = {name: [] for name in HEADERS}

    def append(name, values):
        assert len(values) == len(HEADERS[name])
        expected[name].append(dict(zip(HEADERS[name], values)))

    provenance = lambda r: r["source"] + ":" + r["record"]
    module_of = lambda s: owners[s["contribution"]]["module"]
    homes = {}
    for gid, g in groups.items():
        review = next(r for r in evidence.values()
                      if r["kind"] == "replicated-policy-review-v1" and r["entity"] == gid)
        reviewed = json.loads(review["detail"])
        home = symbols[copies[g["home"]][0]["entity"]]
        owner = owners[home["contribution"]]
        homes[gid] = home
        append("replicated-groups-v1", [
            gid, review["id"], g["policy"], g["linkage"], g["home"], home["id"], owner["module"],
            owner["id"], home["rva"], home["size"], owner["kind"], reviewed["data_digest"],
            reviewed["lifecycle_digest"], reviewed["comparison_digest"], provenance(review),
            *(str(reviewed[k]).lower() for k in ("address_identity", "initialization", "destruction", "runtime_scope"))])
    omitted = []  # (unit, owner, start, end) of every copy the policy leaves out
    for cid, (record, c) in copies.items():
        s = symbols[record["entity"]]
        owner = owners[s["contribution"]]
        # These fixtures use native module data copies.
        assert c["unit_kind"] == "module" and c["unit"] == owner["module"]
        append("replicated-copies-v1", [
            cid, c["group"], s["id"], c["unit"], c["unit_kind"], owner["module"], owner["module"],
            owner["id"], owner["rva"], owner["size"], owner["section"], owner["alignment"],
            s["rva"], s["size"], owner["kind"], s["name"], s["binding"], provenance(record)])
        g = groups[c["group"]]
        if g["policy"] != "single":
            continue
        home = homes[c["group"]]
        home_owner = owners[home["contribution"]]
        append("replicated-targets-v1", [
            s["id"], c["group"], "copy", g["linkage"], home["id"], home_owner["module"], home_owner["id"],
            home_owner["kind"], hex(int(home["rva"], 0))])
        if cid != g["home"]:
            start, size = int(s["rva"], 0), int(s["size"], 0)
            omitted.append((owner["module"], owner["id"], start, start + size))
            append("replicated-omissions-v1", [
                owner["module"], s["id"], c["group"], "copy", "false", "false", s["name"], owner["id"],
                owner["section"], owner["module"], hex(start), hex(size),
                "Single policy " + g["linkage"] + ", home " + modules[home_owner["module"]]["name"]])
    defined_aliases = set()
    for pid, (record, a) in placements.items():
        copy_record, c = copies[a["copy"]]
        gid = c["group"]
        g, home = groups[gid], homes[gid]
        s = symbols[a["alias"]]
        native_copy = symbols[copy_record["entity"]]
        offset = int(s["rva"], 0) - int(native_copy["rva"], 0)
        peers = [(r, p) for r, p in placements.values()
                 if copies[p["copy"]][1]["group"] == gid and p["linkage"] == a["linkage"]]
        assert all(int(symbols[p["alias"]]["rva"], 0) -
                   int(symbols[copies[p["copy"]][0]["entity"]]["rva"], 0) == offset and
                   symbols[p["alias"]]["size"] == s["size"] for _, p in peers)
        root_alias = a["linkage"] == g["linkage"] and offset == 0 and s["size"] == home["size"]
        representative = home["id"] if root_alias else min(
            (p["alias"] for _, p in peers),
            key=lambda sid: (next(p["copy"] for _, p in peers if p["alias"] == sid) != g["home"], sid))
        representative_record = next((r for r, p in peers if p["alias"] == representative), None)
        output = home["id"] if root_alias else "replicated-alias:" + representative_record["id"]
        home_owner = owners[home["contribution"]]
        append("replicated-targets-v1", [
            s["id"], gid, "alias", a["linkage"], output, home_owner["module"], home_owner["id"],
            home_owner["kind"], hex(int(home["rva"], 0) + offset)])
        # Only the representative of a name other than the group's own is a definition, in the home's unit.
        if output != home["id"] and representative == s["id"]:
            defined_aliases.add((home_owner["module"], s["id"]))
    for s in symbols.values():
        if not s["rva"] or not s["contribution"]:
            continue
        unit, at = module_of(s), int(s["rva"], 0)
        inside = any(u == unit and o == s["contribution"] and begin <= at < end for u, o, begin, end in omitted)
        placed = any(p["alias"] == s["id"] for _, p in placements.values())
        if inside or (placed and (unit, s["id"]) not in defined_aliases):
            append("replicated-hidden-v1", [unit, s["id"], s["id"]])
    order = lambda row: tuple(row[k] for k in row)
    for name in HEADERS:
        assert all(list(row) == HEADERS[name] for row in tables[name]), name
        assert sorted(tables[name], key=order) == sorted(expected[name], key=order), name
    return tables


def check_inventory_controls(root):
    tables = verify_inventory(root)
    controls = 0
    # Every cell is part of the contract: corrupt each one, plus drop/duplicate
    # every nonempty family. Reconstruct expected facts again for every control.
    for name, rows in tables.items():
        for i, row in enumerate(rows):
            for column in row:
                bad = copy.deepcopy(tables)
                bad[name][i][column] += "!"
                try:
                    verify_inventory(root, bad)
                except (AssertionError, ValueError, KeyError):
                    controls += 1
                else:
                    raise AssertionError(("Contradictory inventory accepted", name, column))
        if rows:
            for replacement in (rows[:-1], rows + [rows[0]]):
                bad = copy.deepcopy(tables)
                bad[name] = replacement
                try:
                    verify_inventory(root, bad)
                except AssertionError:
                    controls += 1
                else:
                    raise AssertionError(("Incomplete/duplicate inventory accepted", name))
    return controls
