"""Independently verify replica payloads from chosen bytes and saved decisions.

This component checks data equivalence and field consistency. It does not prove
native-schema validity, lifecycle safety, policy validity or correct COFF output.
No producer summary is an input.
"""
import bisect
import hashlib
import struct

from verify_replicated_data import STORAGE, frame, need, num, overlap, real_bytes


class Intervals:
    """Bounded interval queries; identical physical ranges retain their identities."""

    def __init__(self, rows, budget):
        self.budget = budget
        budget.retain(512 * len(rows))
        budget.step(len(rows) * max(1, len(rows).bit_length()))
        self.rows = sorted(rows, key=lambda row: (row[0], row[1], row[2]))
        self.starts = []
        self.ends = []
        maximum = 0
        for start, end, identity in self.rows:
            budget.step()
            need(0 <= start < end <= 1 << 32, "interval address domain")
            self.starts.append(start)
            maximum = max(maximum, end)
            self.ends.append(maximum)

    def touching(self, start, end):
        self.budget.step(2 * max(1, len(self.rows).bit_length()))
        high = bisect.bisect_left(self.starts, end)
        first = bisect.bisect_right(self.ends, start, 0, high)
        for index in range(first, high):
            self.budget.step()
            a, b, identity = self.rows[index]
            if overlap(start, end, a, b):
                yield identity


class ImageGeometry:
    """Original PE backing, zero-fill and execute flags, with disjoint ranges."""

    def __init__(self, image, budget):
        self.image, self.budget = image, budget
        data = image.data
        pe = struct.unpack_from("<I", data, 0x3c)[0]
        count, optional_size = struct.unpack_from("<H", data, pe + 6)[0], struct.unpack_from("<H", data, pe + 20)[0]
        table = pe + 24 + optional_size
        need(optional_size >= 96 and count and table + count * 40 <= image.header_size,
             "complete PE section table")
        need(0 < image.header_size <= min(len(data), image.size) and image.base + image.size <= 1 << 32,
             "PE image/header domain")

        optional = pe + 24
        executable = struct.unpack_from("<H", data, pe + 22)[0] & 2
        section_alignment, file_alignment = struct.unpack_from("<II", data, optional + 32)
        power = lambda value: value > 0 and value & (value - 1) == 0
        need(pe >= 64 and executable and power(section_alignment) and power(file_alignment) and
             file_alignment <= 65536 and section_alignment >= file_alignment and
             (section_alignment == file_alignment if section_alignment < 4096 else file_alignment >= 512),
             "PE alignment/header contract")
        need(image.size % section_alignment == 0 and image.header_size % file_alignment == 0,
             "aligned PE image/header extents")
        directories = struct.unpack_from("<I", data, optional + 92)[0]
        need(directories <= (optional_size - 96) // 8, "complete PE directory declarations")
        budget.retain(1024 * (count + 1))
        budget.step(2 * count * max(1, count.bit_length()))
        ranges = [(0, image.header_size, image.header_size, 0, 0)]
        raw_ranges = [(0, image.header_size)]
        for index in range(count):
            budget.step()
            at = table + 40 * index
            virtual, start, raw_size, raw = struct.unpack_from("<IIII", data, at + 8)
            flags = struct.unpack_from("<I", data, at + 36)[0]
            virtual = virtual or raw_size
            if section_alignment >= 4096 and raw == 0 and flags & 0x80:  # as Pe reads it
                raw_size = 0
            end = start + max(virtual, raw_size)
            need(start % section_alignment == 0 and end <= image.size, "PE section image domain")
            if end > start:
                ranges.append((start, end, start + raw_size, raw, flags))
            if raw_size:
                need(raw + raw_size <= min(len(data), 1 << 32) and raw % file_alignment == 0 and
                     raw_size % file_alignment == 0 and (section_alignment >= 4096 or raw == start),
                     "PE raw section backing")
                raw_ranges.append((raw, raw + raw_size))
        self.ranges = sorted(ranges)
        self.starts = [r[0] for r in self.ranges]
        for values in (self.ranges, sorted(raw_ranges)):
            for a, b in zip(values, values[1:]):
                budget.step()
                need(a[1] <= b[0], "overlapping PE ranges")

    def containing(self, start, size):
        self.budget.step(max(1, len(self.ranges).bit_length()))
        if not 0 <= start < self.image.size or not 0 < size <= self.image.size - start:
            return None
        index = bisect.bisect_right(self.starts, start) - 1
        if index < 0:
            return None
        row = self.ranges[index]
        return row if start + size <= row[1] else None

    def file_offset(self, start, size):
        row = self.containing(start, size)
        if row is None or start >= row[2] or start + size > row[2]:
            return None
        result = row[3] + start - row[0]
        return result if result + size <= len(self.image.data) else None

    def zero_fill(self, start, size):
        row = self.containing(start, size)
        return row is not None and start >= row[2]

    def executable(self, start, size):
        row = self.containing(start, size)
        return row is not None and bool(row[4] & 0x20000020)


class PayloadReplay:
    """Original data proof only. Other proof stages remain mandatory."""

    def __init__(self, replay, member_bytes=1024 * 1024, payload_bytes=8 * 1024 * 1024):
        need(type(member_bytes) is int and 0 <= member_bytes <= 1024 * 1024 and
             type(payload_bytes) is int and 0 <= payload_bytes <= 8 * 1024 * 1024,
             "payload limits may only be lowered")
        self.replay, self.budget = replay, replay.budget
        self.geometry = ImageGeometry(replay.image, self.budget)
        self.copies, self.fields, self.diagnostics = {}, {}, []
        self.payload_bytes = 0
        self.alias_geometry_valid = True
        model = replay.model.tables
        owner_rows = []
        for owner in model["contribs"].values():
            self.budget.step()
            size, start = num(owner["size"]), num(owner["rva"])
            if size:
                self.budget.retain(128)
                owner_rows.append((start, start + size, owner["id"]))
        owners = Intervals(owner_rows, self.budget)
        accepted = []
        for field in model["relocs"].values():
            self.budget.step()
            if field["state"] == "accepted":
                start = num(field["source"])
                self.budget.retain(128)
                accepted.append((start, start + 4, field["id"]))
        accepted = Intervals(accepted, self.budget)
        payloads = {}
        self.budget.retain(512 * len(replay.copies))
        copy_models = {c["id"]: c for c in replay.copies}
        source_fields = {c["id"]: [] for c in replay.copies}
        for copy in replay.copies:
            identity, symbol, owner = copy["id"], copy["symbol"], copy["owner"]
            size, start = copy["size"], copy["start"]
            storage = owner["kind"]
            self.budget.retain(2048)
            known = bool(symbol["size"])
            literal = real_bytes(symbol["name"])
            if known:
                extent = 1
            elif symbol.get("type") and replay.model.types[symbol["type"]].get("size") is not None:
                extent = 2
            else:
                extent = 3 if literal is not None else 0
            row = dict(id=identity, symbol=symbol["id"], name=symbol["name"], rva=start,
                       storage=STORAGE[storage], size=size, extent=extent, backed=False,
                       unique=False, valid=True, raw="", normalized="", symbolic=0, numeric=0)
            self.copies[identity] = row
            if symbol.get("type"):
                declared = replay.model.types[symbol["type"]].get("size")
                if known and declared is not None and num(symbol["size"]) != declared:
                    self.invalid_copy(identity, "replica-extent-conflict")
            if symbol["name"].startswith("__real@") and literal is None:
                self.invalid_copy(identity, "replica-value-name")
            raw = b""
            if size is None or size == 0:
                self.invalid_copy(identity, "replica-extent-unknown")
            elif not 0 <= start < 1 << 32 or size > (1 << 32) - start:
                self.invalid_copy(identity, "replica-extent-domain")
            elif storage != "bss" and (size > member_bytes or size > payload_bytes - self.payload_bytes):
                need(False, "replica initialized payload limit exceeded")
            elif not copy["admitted"]:
                self.invalid_copy(identity, "replica-extent-owner")
            else:
                row["unique"] = all(other == owner["id"] for other in owners.touching(start, start + size))
                if not row["unique"]:
                    self.invalid_copy(identity, "replica-ownership-overlap")
                if storage == "code":
                    self.invalid_copy(identity, "replica-executable-data")
                elif storage == "bss":
                    row["backed"] = self.geometry.zero_fill(start, size)
                    if not row["backed"]:
                        self.invalid_copy(identity, "replica-bss-backing")
                else:
                    at = self.geometry.file_offset(start, size)
                    row["backed"] = at is not None
                    if at is None:
                        self.invalid_copy(identity, "replica-backing")
                    if self.geometry.executable(start, size):
                        row["backed"] = False
                        self.invalid_copy(identity, "replica-executable-data")
                    elif at is not None:
                        self.budget.retain(size * 4)
                        self.budget.step((size + 4095) // 4096)
                        raw = replay.image.read(start, size) if replay.compiler else replay.image.data[at:at + size]
                        self.payload_bytes += size
                        row["raw"] = hashlib.sha256(raw).hexdigest()
            if literal is not None and (size != len(literal) or storage == "bss" or raw != literal):
                self.invalid_copy(identity, "replica-value-name")
            row["valid"] &= row["backed"] and row["unique"]
            payloads[identity] = raw
        for symbol, touched in replay.aliases:
            self.budget.step()
            if symbol["size"] and num(symbol["size"]) > (1 << 32) - num(symbol["rva"]):
                self.alias_geometry_valid = False
                self.issue("replica-alias-extent", symbol["id"])
        for field in replay.fields:
            self.budget.step()
            original = field["row"]
            identity, start = original["id"], num(original["source"])
            self.budget.retain(2048)
            owner = model["contribs"].get(original["contribution"])
            at = self.geometry.file_offset(start, 4)
            source_ok = owner is not None and owner["kind"] != "bss" and at is not None
            source_ok &= owner is not None and num(owner["rva"]) <= start and start + 4 <= num(owner["rva"]) + num(owner["size"])
            source_ok &= all(other == original["contribution"] for other in owners.touching(start, start + 4))
            source_ok &= all(other == identity for other in accepted.touching(start, start + 4))
            state = original["state"]
            need(state in ("accepted", "unresolved", "rejected"), "original reference state")
            if state == "rejected":
                consistent, symbolic = bool(source_ok), False
            elif state == "unresolved":
                consistent, symbolic = False, False
                self.issue("replica-unresolved-field", identity)
            else:
                intended, actual = field["intended"], field["observed"]
                consistent = bool(source_ok and intended is not None and field["compiler_observed"] == intended)
                if original.get("observed_target"):
                    consistent &= actual is not None and not actual[1] and num(original["observed_target"]) == actual[0]
                if original.get("observed_absolute_value"):
                    consistent &= actual is not None and actual[1] and num(original["observed_absolute_value"]) == actual[0]
                symbolic = bool(consistent)
                if not consistent:
                    self.issue("replica-field-disagreement", identity)
            for cid in field["sources"]:
                copy = self.copies[cid]
                within_copy = (copy["size"] is not None and copy["rva"] <= start and
                               start + 4 <= copy["rva"] + copy["size"])
                if not within_copy or original["contribution"] != copy_models[cid]["owner"]["id"]:
                    consistent, symbolic = False, False
                    self.issue("replica-crossing-field", identity)
                if real_bytes(copy["name"]) is not None and symbolic:
                    consistent, symbolic = False, False
                    self.issue("replica-value-field", cid)
            for cid in field["sources"]:
                self.budget.step()
                self.budget.retain(128)
                source_fields[cid].append(field)
            self.fields[identity] = dict(id=identity, consistent=bool(consistent), symbolic=bool(symbolic))
            if not consistent:
                for cid in field["sources"]:
                    self.copies[cid]["valid"] = False
        forms = []
        for copy in replay.copies:
            identity = copy["id"]
            row = self.copies[identity]
            selected = []
            for field in source_fields[identity]:
                self.budget.step()
                if self.fields[field["row"]["id"]]["symbolic"]:
                    row["symbolic"] += 1
                    selected.append(field)
                else:
                    row["numeric"] += 1
            self.budget.step(len(selected) * max(1, len(selected).bit_length()))
            selected.sort(key=lambda f: num(f["row"]["source"]))
            result = bytearray()
            def append(value):
                self.budget.step()
                framed = frame(value)
                self.budget.retain(2 * len(framed) + 64)
                result.extend(framed)
            append(row["storage"])
            append("" if row["size"] is None else row["size"])
            if row["storage"] != STORAGE["bss"]:
                raw, cursor = payloads[identity], 0
                for field in selected:
                    r = field["row"]
                    offset = num(r["source"]) - row["rva"]
                    need(cursor <= offset and offset + 4 <= len(raw), "normalized field geometry")
                    append(raw[cursor:offset])
                    append("symbolic-field")
                    append(0 if r["kind"] == "dir32" else 1)
                    is_self = r["target"] == row["symbol"]
                    append("self-copy" if is_self else "native-target")
                    if not is_self:
                        append(r["target"])
                    append("fixed" if field["intended"][1] else "image")
                    append(num(r["addend"]))
                    cursor = offset + 4
                append(raw[cursor:])
            row["normalized"] = hashlib.sha256(result).hexdigest()
            forms.append(bytes(result))
        self.payload_equivalent = bool(forms and all(f == forms[0] for f in forms) and
                                       all(c["size"] is not None and c["valid"] for c in self.copies.values()))
        self.original_fields_consistent = all(f["consistent"] for f in self.fields.values())
        if not self.payload_equivalent:
            self.issue("replica-payload-difference", replay.group_id)

    def issue(self, code, identity):
        self.budget.step()
        self.budget.retain(512 + len(identity.encode("utf-8")) * 2)
        self.diagnostics.append((code, identity))

    def invalid_copy(self, identity, code):
        self.copies[identity]["valid"] = False
        self.issue(code, identity)

    def require_equivalent(self):
        need(self.payload_equivalent and self.original_fields_consistent and self.alias_geometry_valid,
             "replica data equivalence/consistency is unproven: " + ",".join(sorted({code for code,_ in self.diagnostics})))

    def summary(self):
        return dict(payload_equal=self.payload_equivalent, fields_consistent=self.original_fields_consistent,
                    alias_geometry_valid=self.alias_geometry_valid, payload_bytes=self.payload_bytes,
                    copies=list(self.copies.values()), fields=list(self.fields.values()),
                    diagnostics=self.diagnostics, native_schema_checked=False, lifecycle_checked=False,
                    policy_checked=False, ordinary_routing_checked=False)
