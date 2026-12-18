"""Verify generated native absolute exports independently and reject rehashed corruption."""
import argparse
import csv
import importlib.util
import itertools
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("v", ROOT / "tools/verify_export.py")
v = importlib.util.module_from_spec(spec); spec.loader.exec_module(v)
sys.path.insert(0, str(ROOT / "tools"))
import verify_replicated_data as replicated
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
        # An object that defines an absolute symbol of its module, with or without its own reference to it,
        # and the objects that refer to the symbol as an undefined external.
        defining=root/"defining"
        def verify_defining(package,project,unit,good=True):
            return run([sys.executable,"-B",ROOT/"tools/verify_export.py","--project",defining/project,"--image",defining/"original.exe",
                        "--export",defining/package,"--module",unit],good)
        for unit in ("exsup","unit","other"): verify_defining("package","project",unit)
        for unit in ("unit","other"): verify_defining("own-package","own-project",unit)
        # The report counts an absolute definition as a definition of its object, not as an undefined symbol.
        counts=json.loads(verify_defining("package","project","exsup").stdout)["counts"]
        assert (counts["owned_definitions"],counts["undefined_symbols"])==(2,0),counts
        counts=json.loads(verify_defining("package","project","unit").stdout)["counts"]
        assert (counts["owned_definitions"],counts["undefined_symbols"])==(1,1),counts
        # The replicated-data reader takes the module key and the symbol header with the module column.
        for project in ("project","own-project"): replicated.Native(defining/project)
        for index,edit in enumerate((
                lambda p:(p/"project.toml").write_text((p/"project.toml").read_text(encoding="utf-8").replace("absolute_symbol_module_version = 1\n",""),encoding="utf-8",newline=""),
                lambda p:[f.write_text(f.read_text(encoding="utf-8").replace(",,exsup\n",",0x1,exsup\n"),encoding="utf-8",newline="")
                          for f in p.glob("symbols/**/*.csv")])):
            changed=defining/f"replicated-{index}";shutil.copytree(defining/"project",changed);edit(changed)
            try: replicated.Native(changed)
            except ValueError: pass
            else: raise AssertionError(f"The replicated-data reader took a changed project {index}")
        # A module whose only content is the absolute definition exports an object with no sections.
        alone=root/"absolute-only"
        for package in ("module","all","physical"):
            run([sys.executable,"-B",ROOT/"tools/verify_export.py","--project",alone/"project","--image",alone/"original.exe",
                 "--export",alone/package,"--module","exsup"])
        # A data symbol with a lead, in a symbol file without the absolute value column, loads next to the defining
        # module's file, which has every column. A lead without its key in project.toml refuses.
        leads=defining/"lead-project"
        headers={path.read_text(encoding="utf-8").split("\n",1)[0].split(",provenance",1)[1] for path in leads.glob("symbols/**/*.csv")}
        assert {",lead",",absolute_value,lead,module"}<=headers,headers
        read=replicated.Native(leads)
        assert read.tables["symbols"]["item"]["lead"]=="0x4" and read.tables["symbols"]["fixed"]["module"]=="exsup"
        for unit in ("exsup","unit","other"): verify_defining("lead-package","lead-project",unit)
        unmarked=defining/"lead-unmarked";shutil.copytree(leads,unmarked)
        manifest=unmarked/"project.toml";text=manifest.read_text(encoding="utf-8")
        assert "symbol_lead_version = 1\n" in text
        manifest.write_text(text.replace("symbol_lead_version = 1\n",""),encoding="utf-8",newline="")
        try: replicated.Native(unmarked)
        except ValueError: pass
        else: raise AssertionError("The replicated-data reader took a lead without symbol_lead_version")
        # The symbol files of one project can mix these headers in any order. One without a lead column fits only
        # beside files without one, or beside the module header.
        base="id,name,display_name,contribution,rva,binding,kind,size,type,catalog,provenance"
        compact,lead,module=base+",lead",base+",absolute_value,lead",base+",absolute_value,lead,module"
        # The replicated-data reader has the loader's rule for the whole project: each symbol file without the module
        # column has a lead column exactly when project.toml has symbol_lead_version.
        def lead_files(name,source,split,changed_header):
            project=defining/name;shutil.copytree(defining/source,project)
            path=project/"symbols/0-40000.csv";header,*rows=path.read_text(encoding="utf-8").splitlines()
            assert header in (base,compact),header
            parts={"0-2000":[row for row in rows if not row.startswith("item,")],
                   "2000-4000":[row for row in rows if row.startswith("item,")]} if split else {"0-40000":rows}
            path.unlink()
            for index,(part,kept) in enumerate(parts.items()):
                new=header
                if index==0:
                    new=changed_header;width=header.count(",")-(header==compact)
                    kept=[",".join(row.split(",")[:width+1])+","*(new.count(",")-width) for row in kept]
                (project/f"symbols/{part}.csv").write_text("\n".join([new,*kept])+"\n",encoding="utf-8",newline="")
            manifest=project/"project.toml";text=manifest.read_text(encoding="utf-8")
            listed='    "symbols/0-40000.csv",\n';assert listed in text
            manifest.write_text(text.replace(listed,"".join(f'    "symbols/{part}.csv",\n' for part in parts)),encoding="utf-8",newline="")
            return project
        assert "item" in replicated.Native(lead_files("lead-compact","lead-project",True,compact)).tables["symbols"]
        replicated.Native(lead_files("lead-full","lead-project",True,lead))
        replicated.Native(lead_files("no-lead-value","project",False,base+",absolute_value"))
        for index,(source,split,header) in enumerate((("lead-project",True,base),("lead-project",True,base+",absolute_value"),
                                                      ("project",False,compact),("project",False,lead))):
            project=lead_files(f"lead-mixed-{index}",source,split,header)
            try: replicated.Native(project)
            except ValueError as error: assert "lead column" in str(error),error
            else: raise AssertionError(f"The replicated-data reader took a symbol file whose lead column disagrees: {source} {header}")
        def symbol_rows(*parts):
            folder=Path(tempfile.mkdtemp(dir=root))
            shutil.copy(leads/"project.toml",folder/"project.toml");(folder/"symbols").mkdir()
            for index,header in enumerate(parts):
                (folder/"symbols"/f"{index}.csv").write_text(header+"\n"+f"s{index}"+","*header.count(",")+"\n",encoding="utf-8",newline="")
            return [row["id"] for row in v.rows_at(folder,"symbols",True)]
        for parts in (*itertools.permutations((compact,lead,module)),(compact,module),(module,compact),(compact,lead),(lead,compact),
                      (base,module),(module,base)):
            assert symbol_rows(*parts)==[f"s{index}" for index in range(len(parts))]
        for parts in ((base,compact),(compact,base),(base,module,compact),(module,base,lead),(base,base+",module")):
            try: symbol_rows(*parts)
            except ValueError: pass
            else: raise AssertionError(f"The export verifier took symbol headers that the loader refuses: {parts}")
        # A definition row that loses its module, or an object symbol that loses its value, refuses.
        for index,(key,value) in enumerate((("module",""),("definition_offset","0x1"))):
            package=defining/f"corrupt-{index}";shutil.copytree(defining/"own-package",package)
            def change(rows):
                for row in rows:
                    if row["name"]=="__except_list" and row["unit"]=="unit": row[key]=value
            rewrite(package,"symbols",change);rehash(package)
            run([driver,"--check-package",package],False);verify_defining(package.name,"own-project","unit",False)
    print("native_absolute_workflow: passed")
if __name__=="__main__":main()
