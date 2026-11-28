"""Derive CodeView facts from the P0 probe's /Z7 and /Zi objects.

Reads the z7.obj and zi.obj that tools/probe_diff_toolchain.py left in an
observation directory (generated from the repository's probe.cpp, never game
code) and writes portable facts: debug section signatures, record kinds, the
type source, and every data record with its type index and size. Sizes are
computed here, independently of the native reader that the facts pin.
Standard library only; inputs are read as data and nothing is executed.
"""

import argparse
import collections
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from coff_reader import CoffObject

SECREL = 0x0B
PRIMITIVE_SIZES = {0x10: 1, 0x11: 2, 0x12: 4, 0x13: 8, 0x20: 1, 0x21: 2, 0x22: 4, 0x23: 8, 0x30: 1, 0x40: 4,
                   0x41: 8, 0x42: 10, 0x70: 1, 0x71: 2, 0x72: 2, 0x73: 2, 0x74: 4, 0x75: 4, 0x76: 8, 0x77: 8}


def numeric(body, at):
    """CodeView numeric leaf: (value, next offset)."""
    value, = struct.unpack_from("<H", body, at)
    if value < 0x8000:
        return value, at + 2
    width = {0x8000: 1, 0x8001: 2, 0x8002: 2, 0x8003: 4, 0x8004: 4}[value]
    return int.from_bytes(body[at + 2:at + 2 + width], "little", signed=value in (0x8000, 0x8001, 0x8003)), at + 2 + width


def primitive_size(index):
    if index & 0x700:
        return 4 if (index & 0x700) == 0x400 else None  # near32 pointer mode
    return PRIMITIVE_SIZES.get(index & 0xFF)


def records(raw, at):
    out = []
    while at + 4 <= len(raw):
        length, kind = struct.unpack_from("<HH", raw, at)
        if length < 2 or at + 2 + length > len(raw):
            raise ValueError("truncated CodeView record")
        out.append((at, kind, raw[at + 4:at + 2 + length]))
        at += 2 + length
    return out


class Types:
    def __init__(self, raw):
        self.records = [(kind, body) for _, kind, body in records(raw, 4)]

    def name(self, kind, body):
        offset = {0x1004: 16, 0x1005: 16, 0x1006: 8}[kind]
        _, at = numeric(body, offset)
        return body[at + 1:at + 1 + body[at]].decode("latin-1")

    def size(self, index, depth=0):
        if depth > 64:
            return None
        if index < 0x1000:
            return primitive_size(index)
        if index - 0x1000 >= len(self.records):
            return None
        kind, body = self.records[index - 0x1000]
        if kind == 0x1001:  # LF_MODIFIER
            return self.size(struct.unpack_from("<I", body, 0)[0], depth + 1)
        if kind == 0x1002:  # LF_POINTER
            return 4 if (struct.unpack_from("<I", body, 4)[0] & 0x1F) == 0x0A else None
        if kind == 0x1003:  # LF_ARRAY_ST
            return numeric(body, 8)[0]
        if kind in (0x1004, 0x1005, 0x1006):  # LF_CLASS_ST, LF_STRUCTURE_ST, LF_UNION_ST
            prop, = struct.unpack_from("<H", body, 2)
            if prop & 0x80:  # Forward reference: the definition has the same kind and name.
                name = self.name(kind, body)
                for other, other_body in self.records:
                    if other == kind and not struct.unpack_from("<H", other_body, 2)[0] & 0x80 \
                            and self.name(other, other_body) == name:
                        return numeric(other_body, 16 if kind != 0x1006 else 8)[0]
                return None
            return numeric(body, 16 if kind != 0x1006 else 8)[0]
        if kind == 0x1007:  # LF_ENUM_ST
            return self.size(struct.unpack_from("<I", body, 4)[0], depth + 1)
        return None



    def layout(self,index):
        result=dict(aggregate=False,complete=False,fields=[])
        seen=set()
        while index>=0x1000:
            if index in seen:raise ValueError("cyclic type")
            seen.add(index)
            kind,body=self.records[index-0x1000]
            if kind==0x1001:
                index=struct.unpack_from("<I",body)[0];continue
            if kind not in (0x1004,0x1005,0x1006):
                result["complete"]=self.size(index) is not None;return result
            result["aggregate"]=True
            if struct.unpack_from("<H",body,2)[0]&0x80:
                wanted=self.name(kind,body)
                definitions=[b for k,b in self.records if k==kind and not struct.unpack_from("<H",b,2)[0]&0x80 and self.name(k,b)==wanted]
                if len(definitions)!=1:return result
                body=definitions[0]
            total=numeric(body,8 if kind==0x1006 else 16)[0]
            field_list=struct.unpack_from("<I",body,4)[0]
            visited=set()
            while field_list:
                if field_list in visited:raise ValueError("cyclic fields")
                visited.add(field_list)
                k,fields=self.records[field_list-0x1000];assert k==0x1203
                field_list=0;at=0
                while at<len(fields):
                    if fields[at]>=0xf0:
                        count=fields[at]&15
                        assert count and fields[at:at+count]==bytes(range(0xf0+count,0xf0,-1))
                        at+=count;continue
                    leaf,=struct.unpack_from("<H",fields,at)
                    if leaf==0x1404:
                        field_list=struct.unpack_from("<I",fields,at+4)[0];at+=8;assert at==len(fields);break
                    if leaf!=0x1405:return result
                    field_type,=struct.unpack_from("<I",fields,at+4)
                    offset,at=numeric(fields,at+8)
                    name=fields[at+1:at+1+fields[at]].decode("latin-1");at+=1+fields[at]
                    size=self.size(field_type)
                    if field_type>=0x1000 and self.records[field_type-0x1000][0]==0x1205:
                        underlying,width,pos=struct.unpack_from("<IBB",self.records[field_type-0x1000][1])
                        size=self.size(underlying)
                    assert offset>=0 and offset<=total and (size is None or 0<=size<=total-offset)
                    result["fields"].append(dict(name=name,offset=offset,size=size))
            result["complete"]=all(f["size"] is not None for f in result["fields"])
            return result
        result["complete"]=primitive_size(index) is not None
        return result


def inspect(path):
    obj = CoffObject(path.read_bytes())
    facts = {"debug_s": [], "debug_t": None, "data": []}
    types = None
    for section in obj.sections:
        if section.name != ".debug$T":
            continue
        raw = obj.payload(section)
        signature, = struct.unpack_from("<I", raw, 0)
        kinds = collections.Counter(kind for _, kind, _ in records(raw, 4))
        facts["debug_t"] = {"signature": signature, "kinds": {f"0x{k:04x}": v for k, v in sorted(kinds.items())}}
        if 0x16 in kinds:
            facts["debug_t"]["type_server"] = True
        else:
            types = Types(raw)
    for section in obj.sections:
        if section.name != ".debug$S":
            continue
        raw = obj.payload(section)
        signature = struct.unpack_from("<I", raw, 0)[0] if len(raw) >= 4 else None
        start = 4 if signature == 2 else 0
        kinds = collections.Counter(kind for _, kind, _ in records(raw, start))
        facts["debug_s"].append({"signature": signature if start else None,
                                 "kinds": {f"0x{k:04x}": v for k, v in sorted(kinds.items())}})
        relocations = {offset: (symbol, kind) for offset, symbol, kind in section.relocations}
        for at, kind, body in records(raw, start):
            if kind not in (0x1007, 0x1008):  # S_LDATA32_ST, S_GDATA32_ST
                continue
            index, offset = struct.unpack_from("<II", body, 0)
            name = body[11:11 + body[10]].decode("latin-1")
            relocation = relocations.get(at + 8)
            target = obj.by_index[relocation[0]].name if relocation and relocation[1] == SECREL else None
            size = types.size(index) if types else primitive_size(index) if index < 0x1000 else None
            facts["data"].append({"record": f"0x{kind:04x}", "name": name, "coff_symbol": target,
                                  "type_index": f"0x{index:x}", "offset": offset, "size": size,
                                  "layout": types.layout(index) if types else None})
    return facts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--observations", type=Path, required=True, help="probe output directory")
    parser.add_argument("--profile", choices=("msvc5", "msvc6"), required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    source = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "diff-toolchain" / "probe.cpp"
    summary = {"schema": 1, "profile": args.profile,
               "deriver_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
               "source_hashes": {"probe.cpp": hashlib.sha256(source.read_bytes()).hexdigest()}, "objects": {}}
    for variant in ("z7", "zi"):
        path = args.observations / f"{variant}.obj"
        summary["objects"][variant] = {"sha256": hashlib.sha256(path.read_bytes()).hexdigest(), **inspect(path)}
    args.out.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
