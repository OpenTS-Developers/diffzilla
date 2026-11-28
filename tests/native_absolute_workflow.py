"""Verify generated native absolute exports independently and reject rehashed corruption."""
import argparse
import csv
import importlib.util
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("v", ROOT / "tools/verify_export.py")
v = importlib.util.module_from_spec(spec); spec.loader.exec_module(v)
def run(args, good=True):
    result = subprocess.run(list(map(str,args)), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=90)
    assert (result.returncode == 0) == good, (args,result.stdout,result.stderr)
    return result

def rewrite(directory,family,change):
    for path in directory.glob(family+"*.csv"):
        with path.open(encoding="utf-8",newline="") as stream:
            reader=csv.DictReader(stream); header=reader.fieldnames; rows=list(reader)
        change(rows)
        with path.open("w",encoding="utf-8",newline="") as stream:
            writer=csv.DictWriter(stream,fieldnames=header,lineterminator="\n"); writer.writeheader();writer.writerows(rows)
def rehash(directory):
    path=directory/"export.toml"; text=path.read_text(); text=text[:text.rfind("export_id = ")]
    path.write_text(text+'export_id = "'+v.export_digest(directory)+'"\n',encoding="utf-8",newline="")
def main():
    parser=argparse.ArgumentParser();parser.add_argument("--driver",type=Path,required=True);args=parser.parse_args();driver=args.driver.resolve()
    with tempfile.TemporaryDirectory(prefix="native-absolute-proof-") as directory:
        root=Path(directory)/"case";run([driver,root])
        def verify(package,project="project",unit="unit",good=True):
            return run([sys.executable,"-B",ROOT/"tools/verify_export.py","--project",root/project,"--image",root/"original.exe","--export",package,"--module",unit],good)
        verify(root/"package"); verify(root/"fold-package","fold-project","fold-unit")
        mutations=[("symbols","absolute_value","0x1"),("symbols","rva","0x0"),
                   ("relocations","original_absolute_destination","0x1"),("relocations","observed_absolute_value","0x1"),
                   ("relocations","original_destination","0x0"),("relocations","original_addend","-1")]
        for index,(family,key,value) in enumerate(mutations):
            package=root/f"corrupt-{index}";shutil.copytree(root/"package",package)
            def change(rows):
                for row in rows:
                    if family=="relocations" or row.get("absolute_value"):
                        row[key]=value
            rewrite(package,family,change);rehash(package)
            run([driver,"--check-package",package],False);verify(package,good=False)
        # Absolute columns are part of every package; a stale version marker is an unknown key.
        marker=root/"stale-marker";shutil.copytree(root/"package",marker)
        manifest=marker/"export.toml";text=manifest.read_text()
        manifest.write_text(text.replace("revision = 2\n","revision = 2\nabsolute_reference_version = 1\n",1),encoding="utf-8",newline="")
        rehash(marker);run([driver,"--check-package",marker],False);verify(marker,good=False)
        # A package exported before any absolute reference was accepted carries the same columns, empty.
        run([driver,"--check-package",root/"legacy-package"]);verify(root/"legacy-package","legacy-project")
    print("native_absolute_workflow: passed")
if __name__=="__main__":main()
