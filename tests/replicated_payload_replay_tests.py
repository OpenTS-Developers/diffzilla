"""Cross-check independent replica data semantics against native image captures.

Compiled test drivers generate synthetic inputs. No generated image or object
executes, and no native verdict is an input to the production Python component.
"""
import argparse
import csv
from contextlib import nullcontext
import hashlib
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from verify_replicated_data import Budget, DataReplay, Native
from verify_replicated_payload import ImageGeometry, Intervals, PayloadReplay
from verify_export import Pe
from replicated_data_replay_tests import OBJECTS, WEAK, refuse


def run(command, expected=0):
    result = subprocess.run(list(map(str, command)), capture_output=True, text=True,
                            encoding="utf-8", errors="replace", timeout=180)
    assert result.returncode == expected, (command, result.returncode, result.stdout, result.stderr)
    return result


def snapshot(root):
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in root.rglob("*") if p.is_file() and ".local" not in p.relative_to(root).parts}


def table(project, family, mutate, columns=()):
    paths = sorted((project/family).glob("*.csv"))
    assert len(paths) == 1, (family, paths)
    path = paths[0]
    with path.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream)
        rows, header = list(reader), reader.fieldnames
    mutate(rows)
    text = io.StringIO(newline="")
    writer = csv.DictWriter(text, fieldnames=list(header)+[c for c in columns if c not in header], lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    path.write_text(text.getvalue(), encoding="utf-8", newline="\n")


def set_row(project, family, identity, **values):
    def edit(rows):
        row = next(r for r in rows if r["id"] == identity)
        row.update(values)
    table(project, family, edit)


def image_change(directory, change):
    path = directory/"original.exe"
    old = path.read_bytes()
    data = bytearray(old)
    change(data, Pe(old))
    path.write_bytes(data)
    project = directory/"project"/"project.toml"
    text = project.read_text(encoding="utf-8")
    before, after = hashlib.sha256(old).hexdigest(), hashlib.sha256(data).hexdigest()
    assert before in text
    project.write_text(text.replace(before, after), encoding="utf-8", newline="\n")


def capture(project, image, budget=None, **limits):
    image = Pe(image.read_bytes())
    return PayloadReplay(DataReplay(Native(project, budget), image, "group"), **limits)


def compare(driver, project, image, **limits):
    expected = json.loads(run([driver, "--review-existing", project, image, "group"]).stdout)
    before = snapshot(project)
    result = capture(project, image, **limits)
    actual = result.summary()
    assert snapshot(project) == before
    for key in ("payload_equal", "fields_consistent", "payload_bytes"):
        assert actual[key] == expected[key], (project, key, actual[key], expected[key])
    a, b = ({r["id"]:r for r in values["copies"]} for values in (actual, expected))
    assert set(a) == set(b)
    for identity, row in a.items():
        assert row == b[identity], (project, identity, row, b[identity])
    a, b = ({r["id"]:r for r in values["fields"]} for values in (actual, expected))
    assert set(a) == set(b)
    for identity, row in a.items():
        for key in ("consistent", "symbolic"):
            assert row[key] == b[identity][key], (project, identity, row, b[identity])
    assert not actual["native_schema_checked"] and not actual["lifecycle_checked"] and not actual["policy_checked"]
    return result


class Controls:
    def __init__(self, root, review, driver):
        self.root, self.review, self.driver, self.count = root, review, driver, 0

    def one(self, name, base, change, equal, fields=True, **limits):
        directory = self.root/name
        directory.mkdir()
        source = self.review/base
        shutil.copytree(source/"project", directory/"project", ignore=shutil.ignore_patterns(".local"))
        shutil.copy2(source/"original.exe", directory/"original.exe")
        change(directory, directory/"project")
        result = compare(self.driver, directory/"project", directory/"original.exe", **limits)
        assert result.payload_equivalent == equal and result.original_fields_consistent == fields, (name, result.summary())
        if equal and fields:
            result.require_equivalent()
        else:
            refuse(result.require_equivalent, "Contradictory data authorized: "+name)
        self.count += 1
        return directory, result


def controls(root, review, driver):
    suite = Controls(root, review, driver)
    def last_byte(directory, project):
        def change(data, pe):
            data[pe.file_offset(0x2020, 8)+7] ^= 1
        image_change(directory, change)
    suite.one("bytes-after-nul", "raw", last_byte, False)
    suite.one("storage-class", "raw", lambda d,p: set_row(p,"contribs","data-b",kind="data"), False)
    def unknown(directory, project):
        for identity in ("a","b"):
            set_row(project,"symbols",identity,size="")
    suite.one("unknown-extents", "raw", unknown, False)
    def native_type(directory, project, conflict=False):
        (project/"types").mkdir()
        (project/"types"/"layout.toml").write_text(
            '[types."opaque"]\nkind = "opaque"\nname = "Original layout"\nsize = '+str(12 if conflict else 8)+'\nalignment = 4\n',
            encoding="utf-8",newline="\n")
        for identity in ("a","b"):
            set_row(project,"symbols",identity,size="0x8" if conflict else "",type="opaque")
    suite.one("native-type", "raw", native_type, True)
    suite.one("type-conflict", "raw", lambda d,p: native_type(d,p,True), False)
    def names(directory, project, a, b):
        set_row(project,"symbols","a",name=a)
        set_row(project,"symbols","b",name=b)
    suite.one("user-named-floats", "raw", lambda d,p: names(d,p,"NamedDouble","AnotherNamedDouble"), True)
    suite.one("wrong-value-name", "raw", lambda d,p: names(d,p,"__real@3ff4000000000000","__real@3ff4000000000000"), False)
    suite.one("unsupported-value-name", "raw", lambda d,p: names(d,p,"__real@unconfirmed","__real@unconfirmed"), False)
    def literal(directory, project, legacy):
        bits = bytes.fromhex("000000000000f43f") if legacy else bytes.fromhex("0000a03f")
        def change(data, pe):
            for start in (0x2000,0x2020):
                at = pe.file_offset(start,len(bits))
                data[at:at+len(bits)] = bits
        image_change(directory, change)
        name = "__real@8@3fffa000000000000000" if legacy else "__real@3fa00000"
        names(directory, project, name, name)
        for identity in ("a","b"):
            set_row(project,"symbols",identity,size="")
    suite.one("legacy-real-extent", "raw", lambda d,p: literal(d,p,True), True)
    suite.one("raw-real-extent", "raw", lambda d,p: literal(d,p,False), True)
    suite.one("rejected-self", "symbolic", lambda d,p: set_row(p,"relocs","self-b",state="rejected",target=""), False)
    suite.one("rejected-incoming", "raw", lambda d,p: set_row(p,"relocs","incoming",state="rejected",target=""), True)
    suite.one("unresolved-incoming", "raw", lambda d,p: set_row(p,"relocs","incoming",state="accepted",target=""), True,False)
    suite.one("wrong-incoming-intent", "raw", lambda d,p: set_row(p,"relocs","incoming",addend="2"), True,False)
    def anchors(directory, project):
        set_row(project,"relocs","self-a",target="anchor:data-a")
        set_row(project,"relocs","self-b",target="anchor:data-b")
    suite.one("owner-not-self-identity", "symbolic", anchors, False)
    def competing(directory, project, identity, start):
        def change(rows):
            row = dict(next(r for r in rows if r["id"] == identity),id="competing")
            rows.append(row)
        table(project,"contribs",change)
    suite.one("competing-copy-owner", "raw", lambda d,p: competing(d,p,"data-a",0x2000), False)
    suite.one("competing-source-owner", "raw", lambda d,p: competing(d,p,"code",0x1000), True,False)
    def overlapping(directory, project):
        table(project,"relocs",lambda rows: rows.append(dict(next(r for r in rows if r["id"]=="self-a"),id="overlap")))
    suite.one("overlapping-accepted-fields", "symbolic", overlapping, False,False)
    suite.one("crossing-copy-field", "symbolic", lambda d,p: set_row(p,"symbols","a",size="2"), False,False)
    def chars(directory, project):
        for identity in ("a","b"):
            set_row(project,"symbols",identity,size="1")
        def change(data, pe):
            data[pe.file_offset(0x2020,8)+1] ^= 1
        image_change(directory,change)
    suite.one("char-tail-is-outside", "raw", chars, True)
    def false_bss(directory, project):
        for identity in ("data-a","data-b"):
            set_row(project,"contribs",identity,kind="bss")
    suite.one("initialized-is-not-bss", "raw", false_bss, False)
    def executable(directory, project):
        def change(data, pe):
            at = struct.unpack_from("<I",data,0x3c)[0]
            table = at+24+struct.unpack_from("<H",data,at+20)[0]
            count = struct.unpack_from("<H",data,at+6)[0]
            for n in range(count):
                record = table+40*n
                if struct.unpack_from("<I",data,record+12)[0] == 0x2000:
                    flags = struct.unpack_from("<I",data,record+36)[0] | 0x20000020
                    struct.pack_into("<I",data,record+36,flags)
        image_change(directory,change)
    suite.one("executable-data", "raw", executable, False)

    def relative(directory, project, both):
        for identity in (("self-a","self-b") if both else ("self-b",)):
            set_row(project,"relocs",identity,kind="rel32")
        def change(data,pe):
            for start in ((0x2000,0x2020) if both else (0x2020,)):
                struct.pack_into("<I",data,pe.file_offset(start,4),0)
        image_change(directory,change)
    suite.one("relative-self-fields", "symbolic", lambda d,p: relative(d,p,True), True)
    suite.one("different-relocation-kinds", "symbolic", lambda d,p: relative(d,p,False), False)
    def fixed_zero(directory, project):
        def symbols(rows):
            row = dict(rows[0],id="fixed",name="__except_list",contribution="",rva="",binding="external",
                       kind="data",size="",type="",catalog="",provenance="",absolute_value="0x0")
            fixed.append(row)
        fixed = []
        table(project,"symbols",symbols,columns=("absolute_value",))
        text = io.StringIO(newline="")
        writer = csv.DictWriter(text,fieldnames=list(fixed[0]),lineterminator="\n")
        writer.writeheader()
        writer.writerows(fixed)
        (project/"symbols"/"idrange-00000000-100000000.csv").write_text(
            text.getvalue(),encoding="utf-8",newline="\n")
        def fields(rows):
            for row in rows:
                if row["id"] in ("self-a","self-b"):
                    row.update(target="fixed",addend="0",observed_target="",observed_absolute_value="0x0")
        table(project,"relocs",fields,columns=("observed_absolute_value",))
        def change(data,pe):
            for start in (0x2000,0x2020):
                struct.pack_into("<I",data,pe.file_offset(start,4),0)
        image_change(directory,change)
    suite.one("fixed-absolute-zero-fields", "symbolic", fixed_zero, True)
    def named_pointer(directory, project):
        names(directory,project,"__real@00402004","__real@00402024")
        for identity in ("a","b"):
            set_row(project,"symbols",identity,size="4")
    suite.one("real-is-not-symbolic", "symbolic", named_pointer, False,False)
    def reserved_field(directory, project):
        def change(rows):
            rows.append(dict(rows[0],id="reserved-field",contribution="data-a",source="0x3000",
                             kind="dir32",target="a",addend="0",observed_target="0x3000",
                             state="accepted",provenance=""))
        table(project,"relocs",change)
    suite.one("unbacked-bss-field", "bss", reserved_field, False,False)
    suite.one("bss-no-byte-budget", "large-bss", lambda d,p: None, True,member_bytes=0,payload_bytes=0)
    # Resource refusals occur before materializing initialized payloads.
    source = review/"raw"
    for limits in ({"member_bytes":1},{"payload_bytes":0},{"member_bytes":True},{"payload_bytes":8*1024*1024+1}):
        refuse(lambda limits=limits: capture(source/"project",source/"original.exe",**limits))
        suite.count += 1
    budget = Budget()
    baseline = capture(source/"project",source/"original.exe",budget)
    work, size = 4000000-budget.work_left, 512*1024*1024-budget.bytes_left
    exact = capture(source/"project",source/"original.exe",Budget(work,size))
    assert exact.summary() == baseline.summary()
    for w,b in ((work-1,size),(work,size-1)):
        refuse(lambda w=w,b=b: capture(source/"project",source/"original.exe",Budget(w,b)))
        suite.count += 1
    original = (source/"original.exe").read_bytes()
    for kind in ("alignment","overlap","directories"):
        data = bytearray(original)
        pe = struct.unpack_from("<I",data,0x3c)[0]
        optional = pe+24
        sections = optional+struct.unpack_from("<H",data,pe+20)[0]
        if kind=="alignment":
            struct.pack_into("<I",data,optional+32,0)
        elif kind=="overlap":
            struct.pack_into("<I",data,sections+40+12,0x1000)
        else:
            struct.pack_into("<I",data,optional+92,1000)
        refuse(lambda data=data: ImageGeometry(Pe(bytes(data)),Budget()))
        suite.count += 1
    # A large unrelated catalog must not cause an unbounded Cartesian scan.
    intervals = Intervals([(n*8,n*8+4,str(n)) for n in range(10000)],Budget())
    assert list(intervals.touching(39999,40005)) == ["5000"]
    suite.count += 1
    return suite.count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("review","objects","weak","adoption"):
        parser.add_argument("--"+key,type=Path,required=True)
    parser.add_argument("--work-dir",type=Path)
    args = parser.parse_args()
    if args.work_dir:
        args.work_dir.mkdir()
    driver = args.review.resolve()
    context = nullcontext(str(args.work_dir)) if args.work_dir else tempfile.TemporaryDirectory(prefix="diffzilla-independent-replica-payload-")
    with context as directory:
        root = Path(directory)
        for key in ("review","objects","weak","adoption"):
            run([getattr(args,key).resolve(),"--work-dir",root/key])
        count = 0
        for case in ("raw","symbolic","bss","large-bss"):
            p = root/"review"/case
            compare(driver,p/"project",p/"original.exe").require_equivalent()
            count += 1
        for family,names in (("objects",OBJECTS),("weak",WEAK)):
            for case in names:
                p = root/family/case
                compare(driver,p,p/"original.exe").require_equivalent()
                count += 1
        for case in ("project","no-home","native","aliases"):
            compare(driver,root/"adoption"/case,root/"adoption"/(case+".exe")).require_equivalent()
            count += 1
        cases = root/"controls"
        cases.mkdir()
        negative = controls(cases,root/"review",driver)
        tool = Path(__file__).resolve().parents[1]/"tools"/"verify_replicated_data.py"
        p = root/"review"/"symbolic"
        result = run([sys.executable,"-B",tool,"--project",p/"project","--image",p/"original.exe",
                      "--group","group","--check-payload"])
        summary = json.loads(result.stdout)
        assert summary["data_equivalence_checked"] and summary["data"]["payload_equal"]
        assert not summary["native_schema_checked"] and not summary["lifecycle_checked"] and not summary["policy_checked"]
        bad = cases/"bytes-after-nul"
        run([sys.executable,"-B",tool,"--project",bad/"project","--image",bad/"original.exe",
             "--group","group","--check-payload"],1)
        assert count == 44
    print(f"Independent replica payloads: {count} native capture comparisons and {negative} semantic/admission controls passed")


if __name__=="__main__":
    main()
