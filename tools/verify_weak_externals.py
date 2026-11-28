"""Independently reconstruct reviewed native weak declarations and source projections.

This module reads saved Source/Evidence rows. It neither calls the native tool
nor accepts package joins as authority for native identities or routing.
"""
import csv
import bisect
import functools
import importlib.util
import json
import hashlib
import struct
from pathlib import Path
import re

@functools.lru_cache(maxsize=1)
def _literal_reader():
    # Share the independent value-name decoder, never a native producer result.
    spec = importlib.util.spec_from_file_location('weak_real_values', Path(__file__).with_name('verify_replicated_data.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.real_bytes


DECL_COLUMNS = ["unit", "declaration", "symbol", "name", "fallback", "search",
                "unit_kind", "native_unit", "fallback_kind", "fallback_id", "provenance"]
PROJECTION_COLUMNS = ["unit", "projection", "relocation", "reference", "declaration",
                      "context", "source", "addend", "provenance"]

ORDINARY_COLUMNS = ["unit", "override", "relocation", "reference", "unit_kind", "native_unit",
                    "context", "source", "provenance"]


def need(value, message):
    if not value:
        raise AssertionError("Weak contracts: " + message)


def _object(text, fields, version=1):
    need(type(text) is str and len(text.encode("utf-8")) <= 4096, "bounded detail")
    def pairs(items):
        out = {}
        for key, value in items:
            need(key not in out, "duplicate detail key")
            out[key] = value
        return out
    try:
        value = json.loads(text, object_pairs_hook=pairs,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite")))
    except (ValueError, TypeError, RecursionError) as error:
        raise AssertionError("Weak contracts: invalid JSON detail") from error
    need(type(value) is dict and set(value) == set(fields), "closed detail fields")
    need(not any(type(x) in (dict, list) for x in value.values()), "flat detail")
    need(type(value["version"]) is int and value["version"] == version, "detail version")
    return value


def _text(value, empty=False):
    need(type(value) is str and (empty or value) and len(value.encode("utf-8")) <= 4096
         and not any(ord(c) < 32 or ord(c) == 127 for c in value), "bounded control-free text")
    return value


class _CompilerFields:
    """Private proposal audit over a worker-captured compiler image, not link resolution."""
    def __init__(self, v, manifest, image):
        feature = manifest.get('required_features', {}).get('post-link-patches')
        need(manifest['schema_version'] == 3 and type(feature) is int and feature == 1
             and getattr(image, 'post_link_verified', False) is True
             and hasattr(image, 'raw_image'), 'verified compiler byte basis required')
        raw = image.raw_image
        need(len(raw.data) <= 128 * 1024 * 1024, 'compiler source image bound')
        need((raw.base, raw.size) == (manifest['image']['image_base'], manifest['image']['image_size'])
             and (image.base, image.size) == (raw.base, raw.size)
             and hashlib.sha256(raw.data).hexdigest() == manifest['image']['sha256'], 'compiler image identity')
        capture = getattr(image, 'post_link_patch_set_sha256', None)
        need(type(capture) is str and re.fullmatch(r'[0-9a-f]{64}', capture) is not None,
             'compiler capture identity')
        self.v, self.raw, self.image = v, raw, image

    def audit(self, reference, destination, fixed):
        v = self.v
        source, addend = v.integer(reference['source']), v.integer(reference['addend'])
        kind = reference['kind']
        need(reference['state'] == 'accepted' and kind in ('dir32', 'rel32')
             and -(1 << 31) <= addend < 1 << 31 and 0 <= destination <= 0xffffffff,
             'supported compiler/current field arithmetic')
        original = struct.unpack('<I', self.raw.read(source, 4))[0]
        observed = reference['observed_target']
        absolute = reference.get('observed_absolute_value')
        if observed:
            need(not fixed and not absolute, 'saved original observation domain')
            actual = (original - self.raw.base if kind == 'dir32' else source + 4 + original) & 0xffffffff
            need(actual == v.integer(observed), 'saved original RVA observation')
        if absolute:
            need(fixed and kind == 'dir32' and not observed
                 and original == v.integer(absolute), 'saved original ABS observation')
        if kind == 'dir32':
            expected = destination + (0 if fixed else self.image.base)
            need(expected <= 0xffffffff, 'compiler/current VA range')
        else:
            need(not fixed, 'fixed REL32 is unsupported')
            expected = (destination - source - 4) & 0xffffffff
        current = struct.unpack('<I', self.image.read(source, 4))[0]
        need(current == expected, 'compiler/current encoded field')


def compiler_contracts(v, manifest, tables, image):
    """Private image-backed proposal relation; saved/package admission stays separate.

    The worker must capture the image from this exact mapping's post-link records.
    This function cannot disable the real compiler-image publication gate.
    """
    return Contracts(v, manifest, tables, _compiler_fields=_CompilerFields(v, manifest, image))


class Contracts:
    def __init__(self, v, manifest, tables, *, _compiler_fields=None):
        need(_compiler_fields is None or isinstance(_compiler_fields, _CompilerFields), 'typed compiler audit')
        post_link = manifest.get('required_features', {}).get('post-link-patches')
        need(post_link is None or (manifest['schema_version'] == 3 and type(post_link) is int and post_link == 1),
             'compiler metadata feature/schema')
        self.byte_basis = ('compiler-checked' if _compiler_fields is not None else
                           'compiler-pending' if post_link is not None else 'original')
        self.v, self.tables = v, tables
        self.declarations, self.projections, self.scopes = {}, {}, {}
        self.ordinary = {}
        self.unit_declarations = {}
        self.unit_scoped_modules = set()
        self.visits = 0
        self.charged = 0
        self.original_image_sha256 = manifest['image']['sha256'] if _compiler_fields is not None else ''
        self.compiler_patch_set_sha256 = (_compiler_fields.image.post_link_patch_set_sha256
                                         if _compiler_fields is not None else '')
        if _compiler_fields is not None: self.charge(256)
        feature = manifest.get("required_features", {}).get("weak-externals")
        need(feature is None or type(feature) is int and feature == 1 and manifest["schema_version"] == 3,
             "required feature/schema")
        self.enabled = feature is not None
        for row in tables["evidence"].values():
            self.visit()
            if not row["kind"].startswith(("weak-external-v", "weak-reference-v")):
                continue
            need(self.enabled, "reserved evidence requires weak-externals=1")
            self.charge(1024 + 8 * sum(len(row[key].encode("utf-8")) for key in
                                      ("id", "entity", "source", "record", "detail")))
            need(set(row)=={"id","kind","entity","source","record","detail"}, "closed native evidence columns")
            for field in ("id","entity","source"):
                _text(row[field])
            source = tables["sources"].get(row["source"])
            need(source is not None and set(source)=={"id","label","sha256","records"}
                 and re.fullmatch(r"[0-9a-f]{64}",source["sha256"]) is not None
                 and 1 <= v.integer(row["record"]) <= v.integer(source["records"]) <= (1<<64)-1,
                 "review source/record")
            provenance = row["source"] + ":" + row["record"]
            if row["kind"] == "weak-external-v1":
                need(len(self.declarations) < 4096, "declaration limit")
                detail = _object(row["detail"], ("version", "unit_kind", "unit", "name", "fallback_kind", "search"))
                for field in ("unit_kind", "unit", "name", "fallback_kind"):
                    _text(detail[field])
                need(detail["unit_kind"] in ("module", "unit") and detail["fallback_kind"] in ("symbol", "member"),
                     "scope/fallback kind")
                need(type(detail["search"]) is int and 1 <= detail["search"] <= 3, "search characteristic")
                self.declarations[row["id"]] = dict(detail, id=row["id"], fallback_id=row["entity"],
                                                     provenance=provenance)
            elif row["kind"] == "weak-reference-v2":
                need(len(self.projections) + len(self.ordinary) < 65536, "combined decision limit")
                detail = _object(row["detail"], ("version", "expression", "unit_kind", "unit", "context", "source"), 2)
                for field in ("expression", "unit_kind", "unit", "context"):
                    _text(detail[field])
                _text(detail["source"], True)
                need(detail["expression"] == "ordinary" and detail["unit_kind"] in ("module", "unit")
                     and detail["context"] in ("canonical", "member", "emission"), "ordinary decision kind/scope")
                need((detail["context"] == "canonical") == (detail["source"] == ""), "ordinary source identity")
                self.ordinary[row["id"]] = dict(detail, id=row["id"], reference=row["entity"], provenance=provenance)
            else:
                need(row["kind"] == "weak-reference-v1", "unsupported reserved evidence version")
                need(len(self.projections) + len(self.ordinary) < 65536, "combined decision limit")
                detail = _object(row["detail"], ("version", "declaration", "context", "source", "addend"))
                for field in ("declaration", "context"):
                    _text(detail[field])
                _text(detail["source"], True)
                need(detail["context"] in ("canonical", "member", "emission"), "projection context")
                need(type(detail["addend"]) is int and -(1 << 31) <= detail["addend"] < 1 << 31, "signed projected addend")
                self.projections[row["id"]] = dict(detail, id=row["id"], reference=row["entity"],
                                                    provenance=provenance)
        if not self.declarations and not self.projections and not self.ordinary:
            if self.byte_basis == 'compiler-pending': self.byte_basis = 'original'
            return
        folded_bodies = {g["body"] for g in tables["fold-groups"].values()}
        explicit_modules = {unit["module"] for unit in tables["comparison-units"].values()}
        names = set()
        for d in self.declarations.values():
            self.visit()
            if d["unit_kind"] == "module":
                module = tables["modules"].get(d["unit"])
                need(module is not None and module["id"] not in explicit_modules, "exact implicit module scope")
                d["module"] = module["id"]
            else:
                unit = tables["comparison-units"].get(d["unit"])
                need(unit is not None and unit["module"] in tables["modules"], "exact explicit unit scope")
                d["module"] = unit["module"]
            if d["fallback_kind"] == "symbol":
                s = tables["symbols"].get(d["fallback_id"])
                need(s is not None and s["rva"] and not s.get("absolute_value") and s["binding"] == "external"
                     and s["id"] not in folded_bodies, "ordinary external image fallback")
                d["fallback_rva"], d["kind"], d["fallback_name"] = v.integer(s["rva"]), s["kind"], s["name"]
            else:
                member = tables["fold-members"].get(d["fallback_id"])
                need(member is not None and member["binding"] == "external", "external member fallback")
                group = tables["fold-groups"].get(member["group"])
                need(group is not None, "exact fallback group")
                d["fallback_rva"], d["kind"], d["fallback_name"] = v.integer(group["start"]), "function", member["name"]
            self.charge(4 * (len(d["module"].encode("utf-8")) + len(d["fallback_name"].encode("utf-8"))))
            need(0 <= d["fallback_rva"] <= 0xFFFFFFFF and d["kind"] in ("data", "function"), "fallback image coordinates/kind")
            key = (d["unit_kind"], d["unit"], d["name"])
            need(key not in names, "duplicate weak name in unit")
            names.add(key)
            self.unit_declarations.setdefault((d["unit_kind"], d["unit"]), []).append(d)
            if d["unit_kind"] == "unit":
                self.unit_scoped_modules.add(d["module"])
        for d in self.declarations.values():
            need((d["unit_kind"], d["unit"], d["fallback_name"]) not in names, "implicit weak fallback chain/name collision")
        member_occurrences = {(e["unit"], e["member"]) for e in tables["fold-emissions"].values()}
        for p in self.projections.values():
            self.visit()
            d = self.declarations.get(p["declaration"])
            ref = tables["relocs"].get(p["reference"])
            need(d is not None and ref is not None and ref["state"] == "accepted"
                 and not ref.get("observed_absolute_value"), "accepted image reference/declaration")
            owner = tables["contribs"].get(ref["contribution"])
            need(owner is not None and v.integer(owner["rva"]) <= v.integer(ref["source"])
                 and v.integer(ref["source"]) + 4 <= v.integer(owner["rva"]) + v.integer(owner["size"]), "source owner span")
            if ref["target"].startswith("anchor:"):
                target = tables["contribs"].get(ref["target"][7:])
                need(target is not None, "canonical anchor")
            else:
                target = tables["symbols"].get(ref["target"])
                need(target is not None and target["rva"] and not target.get("absolute_value"), "canonical image target")
            destination = v.integer(target["rva"]) + v.integer(ref["addend"])
            need(-(1 << 31) <= v.integer(ref["addend"]) < 1 << 31 and 0 <= destination <= 0xFFFFFFFF
                 and d["fallback_rva"] + p["addend"] == destination, "preserved original destination")
            if _compiler_fields is None and self.byte_basis != 'compiler-pending':
                need(not ref["observed_target"] or v.integer(ref["observed_target"]) == destination, "canonical observation")
            elif _compiler_fields is not None:
                _compiler_fields.audit(ref, destination, False)
            if p["context"] == "canonical":
                need(not p["source"] and owner["module"] == d["module"], "canonical source scope")
            else:
                need(d["unit_kind"] == "unit", "copied projection needs explicit unit")
                if p["context"] == "emission":
                    occurrence = tables["fold-emissions"].get(p["source"])
                    need(occurrence is not None and occurrence["unit"] == d["unit"], "exact source emission scope")
                    mid = occurrence["member"]
                else:
                    need((d["unit"], p["source"]) in member_occurrences, "source member occurrence (including disabled)")
                    mid = p["source"]
                member = tables["fold-members"].get(mid)
                need(member is not None, "source member")
                group = tables["fold-groups"].get(member["group"])
                need(group is not None and owner["id"] == group["contribution"]
                     and v.integer(group["start"]) <= v.integer(ref["source"])
                     and v.integer(ref["source"]) + 4 <= v.integer(group["start"]) + v.integer(group["size"]), "copied source span")
            key = (d["unit_kind"], d["unit"], ref["id"], p["context"], p["source"])
            need(key not in self.scopes, "duplicate projection scope")
            self.scopes[key] = p

        for p in self.ordinary.values():
            self.visit()
            if p["unit_kind"] == "module":
                module = tables["modules"].get(p["unit"])
                need(module is not None and module["id"] not in explicit_modules, "ordinary implicit module scope")
                p["module"] = module["id"]
            else:
                unit = tables["comparison-units"].get(p["unit"])
                need(unit is not None and unit["module"] in tables["modules"], "ordinary explicit unit scope")
                p["module"] = unit["module"]
                self.unit_scoped_modules.add(p["module"])
            ref = tables["relocs"].get(p["reference"])
            need(ref is not None and ref["state"] == "accepted" and ref["kind"] in ("dir32", "rel32"),
                 "ordinary decision needs an accepted supported field")
            owner = tables["contribs"].get(ref["contribution"])
            need(owner is not None and v.integer(owner["rva"]) <= v.integer(ref["source"])
                 and v.integer(ref["source"]) + 4 <= v.integer(owner["rva"]) + v.integer(owner["size"]),
                 "ordinary field owner bounds")
            fixed = False
            if ref["target"].startswith("anchor:"):
                target = tables["contribs"].get(ref["target"][7:])
                need(target is not None, "ordinary canonical anchor")
                anchor = v.integer(target["rva"])
            else:
                target = tables["symbols"].get(ref["target"])
                need(target is not None and bool(target["rva"]) != bool(target.get("absolute_value")),
                     "ordinary canonical target needs one coordinate domain")
                fixed = bool(target.get("absolute_value"))
                anchor = v.integer(target["absolute_value"] if fixed else target["rva"])
            addend = v.integer(ref["addend"])
            destination = anchor + addend
            need(-(1 << 31) <= addend < 1 << 31 and 0 <= destination <= 0xFFFFFFFF,
                 "ordinary canonical arithmetic")
            if fixed:
                need(ref["kind"] == "dir32" and not ref["observed_target"], "ordinary fixed domain")
                if _compiler_fields is None and self.byte_basis != 'compiler-pending':
                    need(not ref.get("observed_absolute_value") or v.integer(ref["observed_absolute_value"]) == destination,
                         "ordinary fixed observation")
            else:
                need(not ref.get("observed_absolute_value"), "ordinary image domain")
                if _compiler_fields is None and self.byte_basis != 'compiler-pending':
                    need(not ref["observed_target"] or v.integer(ref["observed_target"]) == destination,
                         "ordinary image observation")
            if _compiler_fields is not None:
                _compiler_fields.audit(ref, destination, fixed)
            if p["context"] == "canonical":
                need(owner["module"] == p["module"], "ordinary canonical source scope")
            else:
                need(p["unit_kind"] == "unit", "copied ordinary decision needs explicit unit")
                mid = p["source"]
                if p["context"] == "emission":
                    occurrence = tables["fold-emissions"].get(mid)
                    need(occurrence is not None and occurrence["unit"] == p["unit"], "ordinary exact source occurrence")
                    mid = occurrence["member"]
                else:
                    need((p["unit"], mid) in member_occurrences, "ordinary member occurrence (including disabled)")
                member = tables["fold-members"].get(mid)
                need(member is not None, "ordinary source member")
                group = tables["fold-groups"].get(member["group"])
                need(group is not None and owner["id"] == group["contribution"]
                     and v.integer(group["start"]) <= v.integer(ref["source"])
                     and v.integer(ref["source"]) + 4 <= v.integer(group["start"]) + v.integer(group["size"]),
                     "ordinary copied source span")
            key = (p["unit_kind"], p["unit"], ref["id"], p["context"], p["source"])
            need(key not in self.scopes, "duplicate weak/ordinary decision scope")
            self.charge(512 + 4 * sum(len(str(value).encode("utf-8")) for value in p.values()))
            self.scopes[key] = p

    def validate_fallback(self, declaration, sections, image):
        """Selected dependency geometry; unrelated modules remain outside this gate."""
        need(self.byte_basis != 'compiler-pending', 'compiler-pending weak metadata requires image audit')
        v, tables = self.v, self.tables
        need(not declaration["name"].startswith("__real@"), "value-named weak primary needs link-context evidence")
        if declaration["fallback_name"].startswith("__real@"):
            literal = _literal_reader()(declaration["fallback_name"])
            need(literal is not None, "unsupported compiler literal name")
            need(declaration["kind"] == "data" and declaration["fallback_kind"] == "symbol", "compiler literal storage")
            target = tables["symbols"][declaration["fallback_id"]]
            start = declaration["fallback_rva"]
            need(not target["size"] or v.integer(target["size"]) >= len(literal), "compiler literal established extent")
            if target["contribution"]:
                owner = tables["contribs"][target["contribution"]]
                need(owner["kind"] != "bss", "compiler literal needs initialized storage")
                need(v.integer(owner["rva"]) <= start and start + len(literal) <= v.integer(owner["rva"]) + v.integer(owner["size"]),
                     "compiler literal declared extent")
            need(image.file_offset(start, len(literal)) is not None, "compiler literal initialized backing")
            need(image.read(start, len(literal)) == literal, "compiler literal chosen value")
            if not hasattr(self, "_literal_fields"):
                self.charge(64 * len(tables["relocs"]))
                self._literal_fields = []
                for reference in tables["relocs"].values():
                    self.visit()
                    if reference["state"] == "accepted":
                        self._literal_fields.append(v.integer(reference["source"]))
                self._literal_fields.sort()
            at = bisect.bisect_left(self._literal_fields, max(0, start - 3))
            need(at == len(self._literal_fields) or self._literal_fields[at] >= start + len(literal),
                 "compiler literal contains symbolic field")
        if declaration["fallback_kind"] == "member":
            member = tables["fold-members"][declaration["fallback_id"]]
            symbol = tables["symbols"][tables["fold-groups"][member["group"]]["body"]]
        else:
            symbol = tables["symbols"][declaration["fallback_id"]]
        need(symbol["rva"] and 0 <= v.integer(symbol["rva"]) < image.size, "fallback outside original image")
        if not symbol["contribution"]:
            return
        c = tables["contribs"][symbol["contribution"]]
        start, size = v.integer(c["rva"]), v.integer(c["size"])
        need(start <= v.integer(symbol["rva"]) <= start + size, "fallback outside declared allocation")
        section = sections[c["section"]]
        need(v.integer(section["start"]) <= start and start + size <= v.integer(section["end"])
             and start + size <= image.size and c["comdat"] == "false", "fallback allocation bounds/COMDAT")
        if not hasattr(self, "_overlapping"):
            self._overlapping = set()
            count = sum(v.integer(item["size"]) > 0 for item in tables["contribs"].values())
            self.charge(count * 160 + sum(len(item["id"].encode("utf-8")) for item in tables["contribs"].values()))
            ordered = sorted((v.integer(item["rva"]), v.integer(item["rva"]) + v.integer(item["size"]), item["id"])
                             for item in tables["contribs"].values() if v.integer(item["size"]) > 0)
            previous_end, previous_id = -1, ""
            for lower, upper, identity in ordered:
                self.visit()
                if lower < previous_end:
                    self._overlapping.update((identity, previous_id))
                if upper > previous_end:
                    previous_end, previous_id = upper, identity
        need(c["id"] not in self._overlapping, "fallback has overlapping allocation")
        if c["kind"] == "bss":
            for rva, _, raw, raw_size in [(0, 0, 0, image.header_size), *image.sections]:
                lower, upper = max(start, rva), min(start + size, rva + raw_size)
                for first in range(lower, upper, 4096):
                    self.visit()
                    need(not any(image.read(first, min(4096, upper - first))), "nonzero chosen BSS backing")
        elif size:
            need(image.file_offset(start, size) is not None, "unbacked initialized fallback allocation")

    def visit(self):
        self.visits += 1
        need(self.visits <= 4000000, "visited-record bound")

    def charge(self, size):
        self.charged += size
        need(self.charged <= 128 * 1024 * 1024, "working-memory bound")

    def unit(self, unit_id, module_id, mode):
        need(self.byte_basis != 'compiler-pending', 'compiler-pending weak metadata requires image audit')
        if mode == "physical":
            need(module_id not in self.unit_scoped_modules, "physical mode cannot merge unit weak contracts")
        kind = "unit" if unit_id in self.tables["comparison-units"] else "module"
        return self.unit_declarations.get((kind, unit_id), [])

    def projection(self, unit_id, reference_id, source):
        found = self.decision(unit_id, reference_id, source)
        return found if found is not None and found.get("expression") != "ordinary" else None

    def ordinary_override(self, unit_id, reference_id, source):
        found = self.decision(unit_id, reference_id, source)
        return found if found is not None and found.get("expression") == "ordinary" else None

    def decision(self, unit_id, reference_id, source):
        need(self.byte_basis != 'compiler-pending', 'compiler-pending weak metadata requires image audit')
        kind = "unit" if unit_id in self.tables["comparison-units"] else "module"
        contexts = (("emission", source["id"]), ("member", source["member"])) if source else (("canonical", ""),)
        for context, sid in contexts:
            found = self.scopes.get((kind, unit_id, reference_id, context, sid))
            if found is not None:
                return found
        return None


def package_rows(v, export, package):
    """Closed and contiguous provenance families, including mandatory empty tables. The declaration
    table marks a weak package; the projection and ordinary-override tables come with it."""
    weak = v.package_has(export, "weak-externals-v1")
    specs = (("weak-externals-v1", DECL_COLUMNS, weak),
             ("weak-reference-projections-v1", PROJECTION_COLUMNS, weak),
             ("weak-ordinary-overrides-v2", ORDINARY_COLUMNS, weak))
    for path in export.iterdir():
        if path.name.startswith(("weak-external", "weak-reference", "weak-ordinary")):
            need(path.is_file() and any(re.fullmatch(re.escape(f) + r"(?:-[1-9][0-9]*)?\.csv", path.name)
                                       for f, _, _ in specs), "unknown reserved weak package family")
    result = []
    for family, header, required in specs:
        parts = list(export.glob(family + "*.csv"))
        need(bool(parts) == required and len(parts) <= 4096, "weak table presence/count")
        numbered = {}
        for path in parts:
            suffix = path.stem[len(family):]
            index = int(suffix[1:]) if suffix else 0
            need(index <= 4096 and index not in numbered, "invalid/repeated weak table part")
            numbered[index] = path
            need(path.stat().st_size <= 512 * 1024, "weak package part bound")
            raw = path.read_bytes()
            need(raw.endswith(b"\n") and b"\r" not in raw and b"\0" not in raw
                 and len(raw.splitlines()) <= 4097 and all(len(line) < 4096 for line in raw.splitlines()),
                 "weak CSV record bounds")
            with path.open(encoding="utf-8", newline="") as stream:
                rows = csv.reader(stream)
                need(next(rows, None) == header, "closed weak package header")
                for row in rows:
                    need(len(row) == len(header), "closed weak package row width")
                    for cell in row:
                        _text(cell, True)
        need(set(numbered) == set(range(len(numbered))), "contiguous weak table parts")
        result.append(v.rows_at(export, family))
    need(len(result[0]) <= 4096 and len(result[1]) + len(result[2]) <= 65536, "weak package record bounds")
    return tuple(result)
