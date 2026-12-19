"""Independent check of the replicated policy a package carries, the replicated-*.csv tables.

Objects keep every copy in its real module (Model D, D25), so they are checked as an ordinary export. These tables
say what the adopted policy changes in a comparison: the groups and copies, where a reference to a copy or placed
alias goes, which rows are omitted, and which definitions are left out. Each is rebuilt from the original native
records, PE bytes and independently admitted reviews, and compared exactly. Runtime behavior is not checked.
"""
import csv
import io
from pathlib import Path

from verify_replicated_data import Budget, DataReplay, need, num, real_bytes
from verify_replicated_lifecycle import LifecycleReplay
from verify_replicated_records import ReplicaRecords
from verify_replicated_admission import stored_policy_admission

HEADERS = {
    "replicated-groups-v1": "id review policy linkage home_copy home_symbol home_unit home_owner home_rva size storage "
                            "data_digest lifecycle_digest comparison_digest provenance address_identity initialization "
                            "destruction runtime_scope",
    "replicated-copies-v1": "id group symbol native_unit unit_kind module unit owner owner_rva owner_size section "
                            "alignment rva size storage name binding provenance",
    "replicated-targets-v1": "symbol group kind name output_symbol home_unit home_owner storage home_rva",
    "replicated-omissions-v1": "unit entity group role reference code name owner section module rva size reason",
    "replicated-hidden-v1": "unit symbol original",
}
HEADERS = {key: value.split() for key, value in HEADERS.items()}
ROLES = ("initializer", "initializer-helper", "destructor", "destructor-helper", "initializer-storage",
         "destructor-storage", "initializer-slot")


def hexadecimal(value):
    return "" if value is None or value == "" else hex(num(value) if type(value) is str else value)


class ReplicaDeclarations:
    """Expected policy tables for one saved revision and export mode."""

    def __init__(self, model, image, mode, budget=None):
        need(mode in ("physical", "unfolded"), "exact replica export mode")
        self.model, self.image, self.mode = model, image, mode
        self.budget = budget or model.budget
        self.t = model.tables
        self.records = ReplicaRecords(model)
        need(self.records.groups, "project has no replicated definitions")
        self.rows = {name: [] for name in HEADERS}
        self.admissions = {}
        # Comparison rules: native copy symbol -> home definition, native alias symbol -> output placement, and the
        # omitted copies and roles, per unit.
        self.definitions, self.aliases, self.cuts, self.role_cuts = {}, {}, [], []
        for gid in sorted(self.records.groups):
            self.group(gid, self.definitions, self.aliases)
        self.coalesce(self.definitions, self.aliases)
        for name, rows in self.rows.items():
            self.budget.step(len(rows) * max(1, len(rows).bit_length()))
            rows.sort()

    def append(self, name, values):
        values = [str(v) for v in values]
        need(len(values) == len(HEADERS[name]), "replica row width")
        self.budget.step(len(values)); self.budget.retain(256 + 4 * sum(len(v.encode("utf-8")) for v in values))
        self.rows[name].append(values)

    def effective(self, copy):
        # Physical layout keeps module objects; unfolded uses the copy's native unit.
        return copy["module"] if self.mode == "physical" else copy["unit"]

    def unit_name(self, unit):
        module = self.model.modules.get(unit)
        return module["name"] if module else unit

    def omit(self, unit, entity, gid, role, reference, code, name, owner, start, size, reason):
        self.append("replicated-omissions-v1", [
            unit, entity, gid, role, "true" if reference else "false", "true" if code else "false", name,
            owner["id"] if owner else "", owner["section"] if owner else "", owner["module"] if owner else "",
            hex(start), hex(size), reason])

    def group(self, gid, definitions, aliases):
        self.budget.step()
        life = LifecycleReplay(DataReplay(self.model, self.image, gid), records=self.records)
        admission = stored_policy_admission(life)
        admission.require_admitted()
        self.admissions[gid] = admission
        data, payload, records = life.data, life.payload, self.records
        review = next(r for r in records.reviews.values() if r["group"] == gid)
        policy, linkage = review["policy"], data.group["linkage"]
        copies = {c["id"]: c for c in data.copies}
        home = copies[data.group["home"]]
        hs = home["symbol"]
        if policy == "single":
            need(home["size"] is not None and hs["size"] and num(hs["size"]) == home["size"] and
                 payload.copies[home["id"]]["valid"] and payload.copies[home["id"]]["unique"],
                 "home needs an established native symbol extent and unique backing")
            if linkage.startswith("__real@"):
                named, original = real_bytes(linkage), real_bytes(hs["name"])
                need(named is not None and named == original and len(named) == home["size"] and
                     home["owner"]["kind"] != "bss", "compiler value linkage disagrees with the confirmed literal domain")
                at = payload.geometry.file_offset(home["start"], len(named))
                need(at is not None and self.image.data[at:at + len(named)] == named,
                     "compiler value linkage disagrees with actual original bytes")
        acks = admission.acknowledgements
        self.append("replicated-groups-v1", [
            gid, review["id"], policy, linkage, home["id"], hs["id"], self.effective(home), home["owner"]["id"],
            hexadecimal(hs["rva"]), hexadecimal(hs["size"]), home["owner"]["kind"], review["data_digest"],
            review["lifecycle_digest"], review["comparison_digest"], review["provenance"],
            *("true" if acks[k] else "false" for k in ("address_identity", "initialization", "destruction",
                                                       "runtime_scope"))])
        reason = "Single policy " + linkage + ", home " + self.unit_name(self.effective(home))
        for cid in sorted(copies):
            self.budget.step()
            copy, record = copies[cid], records.copies[cid]
            s, owner = copy["symbol"], copy["owner"]
            effective = self.effective(copy)
            self.append("replicated-copies-v1", [
                cid, gid, s["id"], record["unit"], record["unit_kind"], owner["module"], effective, owner["id"],
                hexadecimal(owner["rva"]), hexadecimal(owner["size"]), owner["section"], hexadecimal(owner["alignment"]),
                hexadecimal(s["rva"]), hexadecimal(s["size"]), owner["kind"], s["name"], s["binding"],
                record["provenance"]])
            if policy == "per-unit":
                continue
            need(payload.copies[cid]["valid"] and payload.copies[cid]["unique"] and s["size"] and
                 copy["size"] == num(s["size"]), "an omitted copy needs an established native symbol extent")
            need(owner["kind"] == home["owner"]["kind"], "copy storage kinds require explicit disposition review")
            rule = dict(group=gid, copy=cid, home_symbol=hs["id"], home_owner=home["owner"]["id"],
                        home_unit=self.effective(home), name=linkage, home_start=home["start"], size=home["size"],
                        storage=home["owner"]["kind"])
            previous = definitions.setdefault(s["id"], rule)
            need(previous["group"] == gid and previous["home_symbol"] == hs["id"],
                 "one native definition belongs to conflicting groups")
            self.append("replicated-targets-v1", [
                s["id"], gid, "copy", linkage, hs["id"], rule["home_unit"], rule["home_owner"], rule["storage"],
                hex(home["start"])])
            if cid != home["id"]:
                self.omit(effective, s["id"], gid, "copy", False, s["kind"] == "function", s["name"], owner,
                          copy["start"], copy["size"], reason)
                self.cuts.append(dict(unit=effective, symbol=s["id"], owner=owner["id"], start=copy["start"],
                                      size=copy["size"]))
        if policy != "single":
            return
        # The roles of every other copy are omitted with it: initializers, destructors, their helpers and slots.
        for role in life.roles:
            self.budget.step()
            if role["copy"] == home["id"] or not role["enabled"]:
                continue
            node = life.nodes[role["node"]]
            need(node["extent"] and node["backed"] and node["unique"] and (node["kind"] != 0 or node["decoded"]),
                 "an omitted lifecycle role needs an established, decoded and uniquely owned extent")
            original = role["original"]
            need(original["entity_kind"] != "emission", "emission lifecycle roles need contextual emission support")
            owner = self.t["contribs"][node["owner"]]
            unit = self.effective(copies[role["copy"]])
            reference = original["entity_kind"] == "reference"
            if reference:
                target = self.t["relocs"].get(role["entity"])
                name = (self.t["symbols"][target["target"]]["name"] if target and target["target"] in self.t["symbols"]
                        else target["target"] if target else role["entity"]) + " slot"
                code = False
            else:
                symbol = self.t["symbols"].get(role["entity"])
                name, code = (symbol["name"], symbol["kind"] == "function") if symbol else (role["entity"], False)
            need(original["role"] in ROLES, "known lifecycle role")
            self.omit(unit, role["entity"], gid, original["role"], reference, code, name, owner, node["rva"],
                      node["size"], reason)
            if not reference:
                self.role_cuts.append(dict(unit=unit, symbol=role["entity"], owner=owner["id"], start=node["rva"],
                                           size=node["size"]))
        placements = {a["alias"]: a for a in records.aliases.values() if a["review"] == review["id"]}
        for p in admission.aliases.placements:
            self.budget.step()
            alias = self.t["symbols"][p["alias"]]
            need(p["alias"] not in aliases, "one native alias has conflicting group placements")
            aliases[p["alias"]] = dict(p, group=gid, placement=placements[p["alias"]]["id"],
                                       home_owner=home["owner"]["id"], home_unit=self.effective(home),
                                       home_symbol=hs["id"], root_name=linkage, home_start=p["home_start"],
                                       home_size=home["size"], group_home_start=home["start"],
                                       storage=home["owner"]["kind"], original_owner=alias["contribution"])

    def coalesce(self, definitions, aliases):
        """Representatives are chosen per group and output name, never per address alone."""
        chosen = {}
        for identity, a in sorted(aliases.items()):
            self.budget.step()
            if a["linkage"] == a["root_name"]:
                need(a["home_start"] == a["group_home_start"] and a["size"] == a["home_size"],
                     "alias output linkage conflicts with the data home extent")
                continue
            key = (a["group"], a["linkage"])
            previous = chosen.get(key)
            if previous is None:
                chosen[key] = a
                continue
            need(a["home_start"] == previous["home_start"] and a["size"] == previous["size"] and
                 a["home_symbol"] == previous["home_symbol"] and a["home_unit"] == previous["home_unit"],
                 "same alias name requires equal home offset and extent")
            here = self.copy_symbol(a) == a["home_symbol"]
            there = self.copy_symbol(previous) == previous["home_symbol"]
            if here and not there or here == there and identity < previous["alias"]:
                chosen[key] = a
        for identity, a in sorted(aliases.items()):
            self.budget.step()
            root = a["linkage"] == a["root_name"]
            representative = a["home_symbol"] if root else chosen[(a["group"], a["linkage"])]["alias"]
            output = a["home_symbol"] if root else "replicated-alias:" + chosen[(a["group"], a["linkage"])]["placement"]
            a["output_symbol"], a["representative"] = output, representative
            self.append("replicated-targets-v1", [
                identity, a["group"], "alias", a["linkage"], output, a["home_unit"], a["home_owner"], a["storage"],
                hex(a["home_start"])])

    def copy_symbol(self, alias):
        return self.records.copies[alias["copy"]]["symbol"]

    def hidden(self, unit, original):
        """A definition the comparison leaves out of this unit: inside an omitted copy or role, or an alias that
        coalesces into another output."""
        alias = self.aliases.get(original)
        if alias:
            return not (alias["home_unit"] == unit and alias["output_symbol"] != alias["home_symbol"] and
                        alias["representative"] == original)
        symbol = self.t["symbols"].get(original)
        for cut in self.cuts + self.role_cuts:
            self.budget.step()
            if cut["unit"] != unit:
                continue
            if cut["symbol"] == original:
                return True
            if symbol and symbol["rva"] and symbol["contribution"] == cut["owner"] and \
                    cut["start"] <= num(symbol["rva"]) < cut["start"] + cut["size"]:
                return True
        return False

    def expected(self, export, units):
        """Groups, copies and targets cover the policy; omitted and hidden rows only the exported units."""
        result = {name: list(rows) for name, rows in self.rows.items()}
        result["replicated-omissions-v1"] = [r for r in result["replicated-omissions-v1"] if r[0] in units]
        hidden = []
        symbols = csv.DictReader(io.StringIO((export / "symbols.csv").read_text(encoding="utf-8")))
        # A COMMON definition has section 0 in its object, and a row of its own.
        common = {(row["unit"], row["symbol"]) for path in sorted(export.glob("common-symbols-v1*.csv"))
                  for row in csv.DictReader(io.StringIO(path.read_text(encoding="utf-8")))}
        for row in symbols:
            self.budget.step()
            defined = row["definition_section"] not in ("", "0") or (row["unit"], row["id"]) in common
            if row["unit"] in units and defined and row["canonical_symbol"] and \
                    self.hidden(row["unit"], row["canonical_symbol"]):
                hidden.append([row["unit"], row["id"], row["canonical_symbol"]])
        result["replicated-hidden-v1"] = sorted(hidden)
        return result


def package_rows(export, family, budget):
    """Strict header, width and line bounds for every package table part."""
    paths = sorted(export.glob(family + "*.csv"))
    need(paths and paths[0].name == family + ".csv", "required replica package table: " + family)
    rows = []
    for path in paths:
        suffix = path.stem[len(family):]
        need(suffix == "" or suffix[0] == "-" and suffix[1:].isdecimal(), "replica table part name")
        text = path.read_text(encoding="utf-8")
        budget.step(len(text) // 64 + 1); budget.retain(4 * len(text))
        need(all(len(line.encode("utf-8")) < 4096 for line in text.splitlines()), "replica table line bound")
        table = list(csv.reader(io.StringIO(text, newline="")))
        need(table and table[0] == HEADERS[family], "exact replica table header: " + family)
        need(all(len(r) == len(HEADERS[family]) for r in table[1:]), "replica table width: " + family)
        rows.extend(table[1:])
    return sorted(rows)


def check_package_declarations(declarations, export, budget=None):
    """Compare the five policy tables exactly."""
    budget = budget or declarations.budget
    # A unit emptied by its own omission stays listed and keeps its omission row.
    units = {r["id"] for r in csv.DictReader(io.StringIO((export / "units.csv").read_text(encoding="utf-8")))
             if r["status"] == "exported"}
    expected = declarations.expected(export, units)
    for family in HEADERS:
        actual = package_rows(export, family, budget)
        need(actual == expected[family], "replica package declarations differ: " + family)
    return dict(groups=len(expected["replicated-groups-v1"]), copies=len(expected["replicated-copies-v1"]),
                targets=len(expected["replicated-targets-v1"]), omissions=len(expected["replicated-omissions-v1"]),
                hidden=len(expected["replicated-hidden-v1"]), admitted=sorted(declarations.admissions),
                replica_declarations_checked=True, runtime_complete=False)


def main():
    import argparse
    import json
    import sys
    import verify_export as base
    from verify_replicated_data import Native, load_image
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("project", "image", "export"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        manifest = base.package_manifest(args.export)
        need(any(args.export.glob("replicated-*.csv")), "replica package tables")
        need(manifest.get("export_mode") in ("physical", "unfolded"), "explicit replica export mode")
        model = Native(args.project)
        image = load_image(args.image, base.Pe, model.budget)
        need(manifest.get("image_sha256") == model.manifest["image"]["sha256"], "package original image identity")
        report = check_package_declarations(ReplicaDeclarations(model, image, manifest["export_mode"]), args.export)
        print(json.dumps(report))
        return 0
    except (ValueError, KeyError, OSError, UnicodeError, TypeError, OverflowError) as error:
        print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
