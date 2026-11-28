"""Portable focused VC5/VC6 evidence, including negative numeric assembler controls."""
from pathlib import Path
import hashlib
import json
ROOT=Path(__file__).resolve().parents[1]/"tests/fixtures/diff-toolchain/seh"
for compiler,count in (("vc5",28),("vc6",26)):
    data=json.loads((ROOT/f"{compiler}-observed.json").read_text())
    assert data["compiler_generated_forms"]=={"MOV":count}
    assert data["assembler_control_forms"]=={"PUSH":4,"POP":4}
    assert data["isolated_forms"]=={"MOV":16}
    assert data["crt"]["except_list_abs_zero"] is True
    for source,digest in data["source_hashes"].items(): assert hashlib.sha256((ROOT/source).read_bytes()).hexdigest()==digest
    for name,obj in data["objects"].items():
        fields=obj["fields"]
        for field in fields:
            assert field["kind"]==6 and field["target"]=="__except_list"
            assert field["target_section"]==0 and field["target_value"]==0 and field["target_storage"]==2
            assert field["field_hex"]=="00000000" and field["instruction_hex"].startswith("64")
        if name.startswith("natural-"): assert all(f["form"]=="MOV" for f in fields)
        elif name.startswith("controls-"):
            # The explicitly numeric PUSH/POP controls carry no __except_list relocation.
            assert len(fields)==2 and {f["form"] for f in fields}=={"PUSH","POP"}
        else: assert len(fields)==4 and all(f["form"]=="MOV" for f in fields)
print("seh_toolchain_probe: passed")
