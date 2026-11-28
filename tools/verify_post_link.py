"""Independent fixed-range compiler-byte views; raw PE identity stays separate."""
import bisect
import hashlib
import json
import struct

FAMILY = "post-link-patches"
KINDS = {"post-link-patch-v1", "post-link-preimage-v1"}
REPLAYED_STORAGE_KINDS = {"function-owned-switch-storage-v2", "function-owned-comparison-storage-v1"}
REPLAYED_WEAK_KINDS = {"weak-external-v1", "weak-reference-v1", "weak-reference-v2"}
PROOF_KINDS = ("function-owned-switch-storage-v", "function-owned-comparison-storage-v",
               "weak-external-v", "weak-reference-v", "replicated-definition-v",
               "replicated-copy-v", "replicated-role-v", "replicated-policy-review-v",
               "replicated-policy-pair-v", "replicated-policy-alias-v")


def need(value, message):
    if not value:
        raise ValueError("Post-link verification: " + message)


IMAGE_BYTES = 128 * 1024 * 1024


def read_source(path):
    need(path.stat().st_size <= IMAGE_BYTES, "source image byte bound")
    with path.open("rb") as stream:
        data = stream.read(IMAGE_BYTES + 1)
    need(len(data) <= IMAGE_BYTES, "source image byte bound")
    return data


def digest(text):
    return type(text) is str and len(text) == 64 and all(c in "0123456789abcdef" for c in text)


def label(text, limit):
    need(type(text) is str and 0 < len(text.encode("utf-8")) <= limit, "bounded UTF-8 text")
    need(all(ord(c) >= 32 and ord(c) != 127 for c in text) and "\ufeff" not in text, "control/BOM in text")


def detail(text, fields):
    need(len(text.encode("utf-8")) <= 4096, "detail limit")
    def closed(pairs):
        need(len(pairs) == len(dict(pairs)), "duplicate JSON key")
        return dict(pairs)
    value = json.loads(text, object_pairs_hook=closed)
    need(type(value) is dict and set(value) == set(fields), "closed detail fields")
    need(type(value["version"]) is int and value["version"] == 1, "detail version")
    return value


def unsigned(value):
    need(type(value) is int and 0 <= value <= 0xffffffffffffffff, "unsigned integer")
    return value


class CompilerImage:
    post_link_verified = True

    def __init__(self, v, manifest, package, tables, raw):
        self.raw_image = raw
        self.data, self.base, self.size = raw.data, raw.base, raw.size
        self.header_size, self.sections = raw.header_size, raw.sections
        need(len(raw.data) <= IMAGE_BYTES and len(raw.sections) <= 4096, "image admission")
        pe = raw.unpack("<I", 0x3c)[0]
        optional_size = raw.unpack("<H", pe + 20)[0]
        need(raw.header_size >= pe + 24 + optional_size + 40 * len(raw.sections), "complete PE header backing")
        virtual = sorted([(0, raw.header_size)] + [(rva, rva + max(size, count)) for rva, size, _, count in raw.sections if max(size, count)])
        need(all(0 <= begin < end <= raw.size for begin, end in virtual), "virtual section bounds")
        need(all(a[1] <= b[0] for a, b in zip(virtual, virtual[1:])), "overlapping virtual sections")
        self.regions = [(0, raw.header_size, 0)] + [(rva, rva + size, file) for rva, _, file, size in raw.sections if size]
        self.regions.sort()
        need(all(a[1] <= b[0] for a, b in zip(self.regions, self.regions[1:])), "overlapping RVA backing")
        physical = sorted((file, file + end - begin) for begin, end, file in self.regions)
        need(all(a[1] <= b[0] for a, b in zip(physical, physical[1:])), "overlapping physical backing")
        self.starts = [region[0] for region in self.regions]
        declarations, blocks, ids = [], [], set()
        for row in tables["evidence"].values():
            kind, identity = row["kind"], row["id"]
            if not (kind.startswith("post-link-patch-v") or kind.startswith("post-link-preimage-v")):
                continue
            need(kind in KINDS, "unsupported evidence version")
            label(identity, 256)
            need(not identity.startswith("anchor:") and identity not in ids, "reserved/duplicate ID")
            ids.add(identity)
            label(row["source"], 256)
            source = tables["sources"].get(row["source"])
            need(source is not None and digest(source["sha256"]) and 0 < v.integer(row["record"]) <= v.integer(source["records"]), "source/record provenance")
            if kind == "post-link-preimage-v1":
                need(len(blocks) < 131072, "block count")
                blocks.append(row)
                continue
            need(len(declarations) < 65536 and row["entity"] == manifest["image"]["id"], "declaration count/image")
            item = detail(row["detail"], ("version", "location", "offset", "size", "preimage_sha256", "note"))
            need(item["location"] in ("file", "rva"), "coordinate domain")
            label(item["note"], 512)
            start, size = unsigned(item["offset"]), unsigned(item["size"])
            bound = len(raw.data) if item["location"] == "file" else raw.size
            need(size > 0 and start <= bound and size <= bound - start, "range bounds")
            expected = item["preimage_sha256"]
            need(expected is None or digest(expected), "preimage digest")
            parts = [(start, 0, size)] if item["location"] == "file" else self.backing(start, size)
            declarations.append({**item, "id": identity, "parts": parts, "blocks": []})
        by_id = {item["id"]: item for item in declarations}
        for row in blocks:
            owner = by_id.get(row["entity"])
            need(owner is not None and owner["preimage_sha256"] is not None, "block owner/known preimage")
            value = detail(row["detail"], ("version", "offset", "bytes"))
            start, text = unsigned(value["offset"]), value["bytes"]
            need(type(text) is str and 0 < len(text) <= 1024 and len(text) % 2 == 0 and all(c in "0123456789abcdef" for c in text), "hex block")
            length = len(text) // 2
            need(start <= owner["size"] and length <= owner["size"] - start, "block extent")
            owner["blocks"].append((start, length, row["detail"]))
        payload = 0
        for item in declarations:
            prefix = 0
            item["blocks"].sort()
            for start, length, _ in item["blocks"]:
                need(start == prefix, "block gap/overlap")
                prefix += length
            known = item["preimage_sha256"] is not None
            need(not known or prefix == item["size"], "incomplete preimage")
            if known:
                payload += item["size"]
                need(payload <= 64 * 1024 * 1024, "preimage admission")
        self.patches = []
        identity = hashlib.sha256()
        def number(value):
            identity.update(struct.pack("<Q", value))
        def framed(text):
            data = text.encode("utf-8")
            number(len(data)); identity.update(data)
        framed("diffzilla.post-link-patches.v1")
        framed(hashlib.sha256(raw.data).hexdigest())
        number(len(declarations))
        changed = False
        for record, item in enumerate(declarations):
            known = item["preimage_sha256"] is not None
            if known:
                preimage = bytearray(item["size"])
                for start, length, encoded in item["blocks"]:
                    value = detail(encoded, ("version", "offset", "bytes"))
                    chunk = bytes.fromhex(value["bytes"])
                    need(value["offset"] == start and len(chunk) == length, "block changed during capture")
                    preimage[start:start + length] = chunk
                need(hashlib.sha256(preimage).hexdigest() == item["preimage_sha256"], "preimage hash mismatch")
            else:
                preimage = None
            observed = hashlib.sha256()
            for file, offset, size in item["parts"]:
                need(file <= len(raw.data) and size <= len(raw.data) - file, "physical backing")
                observed.update(memoryview(raw.data)[file:file + size])
                self.patches.append((file, file + size, offset, preimage))
            observed = observed.hexdigest()
            changed |= preimage is None or item["preimage_sha256"] != observed
            framed(item["id"]); number(0 if item["location"] == "file" else 1)
            number(item["offset"]); number(item["size"]); framed(item["note"]); framed(observed)
            number(int(known))
            if known:
                framed(item["preimage_sha256"])
        self.patches.sort(key=lambda part: part[0])
        need(all(a[1] <= b[0] for a, b in zip(self.patches, self.patches[1:])), "overlapping physical patches")
        need(len(self.patches) <= 131072, "backing-part admission")
        self.patch_ends = [part[1] for part in self.patches]
        self.post_link_patch_set_sha256 = identity.hexdigest()
        need(package.get("post_link_patch_set_sha256") == self.post_link_patch_set_sha256, "package capture identity")
        # Exact storage and weak predicates replay this compiler view. Other
        # reserved versions and replica families retain their safety gate.
        proof = any(row["kind"].startswith(PROOF_KINDS) and row["kind"] not in (REPLAYED_STORAGE_KINDS | REPLAYED_WEAK_KINDS)
                    for row in tables["evidence"].values())
        need(not (proof and changed), "post-link-proof-basis requires compiler-view proof replay")

    def backing(self, start, size):
        need(0 <= start <= self.size and 0 <= size <= self.size - start, "RVA range")
        parts, at = [], start
        while at < start + size:
            index = bisect.bisect_right(self.starts, at) - 1
            need(index >= 0 and at < self.regions[index][1], "missing initialized backing")
            begin, end, file = self.regions[index]
            count = min(start + size, end) - at
            parts.append((file + at - begin, at - start, count))
            at += count
        return parts

    def patched(self, start, size):
        for file, _, count in self.backing(start, size):
            index = bisect.bisect_right(self.patch_ends, file)
            if index < len(self.patches) and self.patches[index][0] < file + count:
                return True
        return False

    def read_file(self, start, size):
        need(type(start) is int and type(size) is int and 0 <= start <= len(self.data)
             and 0 <= size <= min(64 * 1024 * 1024, len(self.data) - start), "file read admission")
        return self._read_parts([(start, 0, size)], size)

    def read(self, start, size):
        need(0 <= size <= 64 * 1024 * 1024, "read admission")
        return self._read_parts(self.backing(start, size), size)

    def _read_parts(self, parts, size):
        overlays = []
        for file, destination, count in parts:
            index = bisect.bisect_right(self.patch_ends, file)
            while index < len(self.patches) and self.patches[index][0] < file + count:
                begin, end, offset, preimage = self.patches[index]
                need(preimage is not None, "read intersects unknown preimage")
                lower, upper = max(file, begin), min(file + count, end)
                overlays.append((destination + lower - file, offset + lower - begin, upper - lower, preimage))
                index += 1
        output = bytearray(size)
        for file, destination, count in parts:
            output[destination:destination + count] = memoryview(self.data)[file:file + count]
        for destination, offset, count, preimage in overlays:
            output[destination:destination + count] = memoryview(preimage)[offset:offset + count]
        return bytes(output)

    def __getattr__(self, name):
        return getattr(self.raw_image, name)


def compiler_image(v, manifest, package, tables, raw):
    feature = manifest.get("required_features", {}).get(FAMILY)
    reserved = any(row["kind"].startswith(("post-link-patch-v", "post-link-preimage-v")) for row in tables["evidence"].values())
    if feature is None:
        need(not reserved and "post_link_patch_set_sha256" not in package, "unexpected post-link knowledge/capture digest")
        return raw
    need(manifest["schema_version"] == 3 and type(feature) is int and feature == 1, "required feature version/schema")
    need(digest(package.get("post_link_patch_set_sha256")), "package capture digest")
    return CompilerImage(v, manifest, package, tables, raw)
