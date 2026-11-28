"""Native saved-project batch reports; generated PE/COFF are data only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--cli",type=Path,required=True)
    parser.add_argument("--driver",type=Path,required=True)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-report-cli-") as temporary:
        root=Path(temporary)
        subprocess.run([str(args.driver.resolve()),"--emit-fixture",str(root)],check=True,timeout=30)
        command=[str(args.cli.resolve()),"diff",str(root/"project"),"--image",str(root/"original.exe"),"--unit","unit","--rebuilt-object",str(root/"rebuilt.obj")]
        source_before={str(p.relative_to(root/"project")):p.read_bytes() for p in (root/"project").rglob("*") if p.is_file() and ".local" not in p.parts}
        image_hash=hashlib.sha256((root/"original.exe").read_bytes()).hexdigest()
        def run(command,extra=(),code=0):
            result=subprocess.run(command+list(extra),capture_output=True,text=True,encoding="utf-8",timeout=60)
            assert result.returncode==code,(result.returncode,result.stdout,result.stderr)
            return result
        report=json.loads(run(command,["--format","json","--fail-under","100"]).stdout)
        assert report["schema"]=="diffzilla.diff-report" and report["source"]=="saved" and report["schema_version"]==5
        assert report["summary"]["code"]["target_bytes"]==report["summary"]["code"]["fully_matched_bytes"]==6
        assert report["summary"]["denominator"]==6 and report["summary"]["fully_matched"] and report["gate"]["passed"]
        assert report["gate"]["score"]=="strict" and report["gate"]["fail_under"]==100
        assert report["image"]["sha256"]==image_hash and len(report["build_sha256"])==len(report["settings_sha256"])==64
        report_file=root/"native-report.json"
        published=run(command,["--format","json","--fail-under","100","--report",str(report_file)])
        assert report_file.read_bytes()==published.stdout.encode("utf-8") and json.loads(published.stdout)==report
        before_report=report_file.read_bytes()
        refused=run(command,["--report",str(report_file)],1)
        assert not refused.stdout and report_file.read_bytes()==before_report
        text_file=root/"native-report.txt"
        text=run(command,["--report",str(text_file)]).stdout
        assert text_file.read_bytes()==text.encode("utf-8")
        assert "0 bytes match (size unknown)" not in text, text
        run(command,["--report",str(root/"missing-parent/report.json")],1)
        run(command,["--report",str(root/"original.exe")],1)
        run(command,["--report",str(root)],1)
        invalid_output=root/"invalid-options.json"
        run(command,["--format","invalid","--report",str(invalid_output)],1)
        assert not invalid_output.exists()

        # Two processes may compute independently; only one publishes the name.
        raced=root/"race.json"
        processes=[subprocess.Popen(command+["--format","json","--report",str(raced)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,encoding="utf-8") for _ in range(2)]
        results=[(process.communicate(timeout=60),process.returncode) for process in processes]
        assert sorted(code for _,code in results)==[0,1],results
        winner=next(streams[0] for streams,code in results if code==0)
        assert raced.read_bytes()==winner.encode("utf-8")
        assert json.loads(winner)==(report | {"gate":report["gate"] | {"fail_under":None}})
        assert not list(root.glob(".diffzilla-report-*.tmp")),"Report staging files leaked"
        record=report["symbols"][0]
        assert record["symbol_id"]=="entry" and record["unit_id"]=="unit" and record["target_rva"]==4096
        assert record["row_count"]==2 and not record["rows_complete"] and "rows" not in record
        assert record["executable_measures"]["strict_percent"]==100
        with_rows=json.loads(run(command,["--format","json","--row-limit","1"]).stdout)
        assert len(with_rows["symbols"][0]["rows"])==1 and with_rows["summary"]==report["summary"]
        assert "6 scored content bytes (selected padding policy)" in run(command).stdout
        objects=root/"objects";objects.mkdir();shutil.copyfile(root/"rebuilt.obj",objects/"unit.obj")
        all_command=[str(args.cli.resolve()),"diff",str(root/"project"),"--image",str(root/"original.exe"),"--all","--rebuilt-root",str(objects)]
        whole=json.loads(run(all_command,["--format","json","--fail-under","100"]).stdout)
        assert whole["scope"]["all_units"] and whole["summary"]==report["summary"] and whole["build_sha256"]==report["build_sha256"]
        data=bytearray((root/"rebuilt.obj").read_bytes());raw=struct.unpack_from("<I",data,40)[0];data[raw+1]=2;(root/"rebuilt.obj").write_bytes(data)
        changed=json.loads(run(command,["--format","json","--fail-under","100"],3).stdout)
        assert changed["summary"]["strict_percent"]<100 and not changed["gate"]["passed"]
        failed_gate_file=root/"failed-gate.json"
        failed_gate=run(command,["--format","json","--fail-under","100","--report",str(failed_gate_file)],3)
        assert json.loads(failed_gate_file.read_bytes())==changed and failed_gate_file.read_bytes()==failed_gate.stdout.encode("utf-8")

        assert changed["summary"]["code"]["fully_matched_bytes"]==0 and changed["build_sha256"]!=report["build_sha256"]
        # Per-build score deltas pair the two builds' reports by entry ID.
        deltas_command=[str(args.cli.resolve()),"diff-deltas"]
        lost=json.loads(run(deltas_command,[str(report_file),str(failed_gate_file),"--format","json"]).stdout)
        assert lost["schema"]=="diffzilla.diff-score-deltas" and lost["counts"]["lost_exact"]==1 and lost["context_changes"]==[]
        assert lost["rows"][0]["before"]["state"]=="exact" and lost["rows"][0]["after"]["strict_percent"]<100
        run(deltas_command,[str(report_file),str(failed_gate_file),"--fail-on-regression"],3)
        regained=run(deltas_command,[str(failed_gate_file),str(report_file),"--fail-on-regression"]).stdout
        assert regained.startswith("Score deltas: 1 newly exact, 0 lost exact") and " -> 100.00" in regained
        assert json.loads(run(deltas_command,[str(report_file),str(report_file),"--format","json"]).stdout)["counts"]["unchanged"]==len(report["symbols"])
        run(deltas_command,[str(report_file),str(root/"original.exe")],1)
        run(deltas_command,[str(report_file)],2)
        run(deltas_command,[str(report_file),str(report_file),"--row-limit","100001"],2)
        data[raw+1]=1;(root/"rebuilt.obj").write_bytes(data)
        assert json.loads(run(command,["--format","json","--fail-under","100"]).stdout)["build_sha256"]==report["build_sha256"]
        # The persistent cache replays a recomputed report exactly and misses on any input change.
        cache=root/"cache";gate=["--format","json","--fail-under","100"];cached=gate+["--cache",str(cache)]
        plain=run(command,gate).stdout
        first=run(command,cached)
        assert first.stdout==plain and "reused" not in first.stderr and len(list(cache.glob("*.json")))==1
        second=run(command,cached)
        assert second.stdout==plain and "reused from the cache" in second.stderr
        replayed_text=run(command,["--cache",str(cache)])
        assert replayed_text.stdout==run(command).stdout and "reused" in replayed_text.stderr
        assert run(command,["--format","json","--cache",str(cache)]).stdout==run(command,["--format","json"]).stdout
        data[raw+1]=2;(root/"rebuilt.obj").write_bytes(data)
        fresh_changed=run(command,gate,3).stdout
        missed=run(command,cached,3)
        assert missed.stdout==fresh_changed and "reused" not in missed.stderr and len(list(cache.glob("*.json")))==2
        data[raw+1]=1;(root/"rebuilt.obj").write_bytes(data)
        assert "reused" in run(command,cached).stderr
        for entry in cache.glob("*.json"): entry.write_bytes(b"{")
        repaired=run(command,cached)
        assert repaired.stdout==plain and "reused" not in repaired.stderr and "reused" in run(command,cached).stderr
        assert not list(cache.glob("*.tmp"))
        # A whole-report miss still takes each unchanged unit from the unit cache.
        units=cache/"units"
        assert len(list(units.glob("*.json")))==2
        for entry in cache.glob("*.json"): entry.unlink()
        by_unit=run(command,cached)
        assert by_unit.stdout==plain and "taken from the unit cache: 1" in by_unit.stderr,by_unit.stderr
        for entry in cache.glob("*.json"): entry.unlink()
        for entry in units.glob("*.json"): entry.write_bytes(b"{")
        damaged=run(command,cached)
        assert damaged.stdout==plain and "unit cache" not in damaged.stderr
        for entry in cache.glob("*.json"): entry.unlink()
        assert "taken from the unit cache: 1" in run(command,cached).stderr
        assert not list(units.glob("*.tmp-*"))
        whole_cached=run(all_command,cached)
        assert json.loads(whole_cached.stdout)["summary"]==whole["summary"] and "reused" in run(all_command,cached).stderr
        image_command=[str(args.cli.resolve()),"diff",str(root/"project"),"--image",str(root/"original.exe"),"--mode","image","--rebuilt-root",str(objects)]
        image_cache=root/"image-cache"
        for fmt in ("text","json"):
            plain_image=run(image_command,["--format",fmt]).stdout
            image_cached=["--format",fmt,"--cache",str(image_cache)]
            assert run(image_command,image_cached).stdout==plain_image
            second_image=run(image_command,image_cached)
            assert second_image.stdout==plain_image and "reused from the cache" in second_image.stderr
        # Import-only archives remain in the stat inventory and allow a real CLI cache hit.
        import_member = bytearray(20)
        struct.pack_into("<HHHH", import_member, 0, 0, 0xffff, 0, 0x14c)
        import_member.extend(b"_f\0s.dll\0")
        struct.pack_into("<I", import_member, 12, len(import_member) - 20)
        header = ("import.obj/".ljust(16) + "0".ljust(12) + "0".ljust(6) + "0".ljust(6)
                  + "0".ljust(8) + str(len(import_member)).ljust(10) + "`\n").encode("ascii")
        import_library = objects / "only-import.lib"
        import_library.write_bytes(b"!<arch>\n" + header + import_member + (b"\n" if len(import_member) % 2 else b""))
        expected_import = run(image_command, ["--format", "json"]).stdout
        imported = run(image_command, ["--format", "json", "--cache", str(image_cache)])
        assert imported.stdout == expected_import and "cache missed" in imported.stderr
        hit_import = run(image_command, ["--format", "json", "--cache", str(image_cache)])
        assert hit_import.stdout == expected_import and "reused from the cache" in hit_import.stderr
        import_library.unlink()
        run(image_command, ["--format", "json", "--cache", str(image_cache)])
        stored=json.loads((image_cache/".local/diffzilla/diff/cache/image/summary.json").read_text(encoding="utf-8"))["payload"]
        image_report=json.loads(second_image.stdout)
        context=stored["context"]
        assert context[0]==image_report["project"]["mapping_digest"] and context[1]==image_hash
        assert context[4].endswith(hashlib.sha256(args.cli.resolve().read_bytes()).hexdigest())
        assert context[7]==image_report["settings"]["pairing_policy_version"] and context[8]==image_report["schema_version"]
        assert stored["entries"][0]["key"][2]==hashlib.sha256((objects/"unit.obj").read_bytes()).hexdigest()
        assert not list(image_cache.rglob("*.tmp*"))
        named_cache=root/"named/cache/image"
        assert run(image_command,["--cache",str(named_cache)]).stdout==run(image_command).stdout
        assert (named_cache/".local/diffzilla/diff/cache/image/summary.json").is_file()
        local_cache=root/"named-local/.local"
        run(image_command,["--cache",str(local_cache)])
        assert (local_cache/"diffzilla/diff/cache/image/summary.json").is_file()
        blocked_cache=root/"cache-is-a-file"; blocked_cache.write_text("synthetic",encoding="ascii")
        failed_cache=run(image_command,["--format","json","--cache",str(blocked_cache)])
        assert failed_cache.stdout==run(image_command,["--format","json"]).stdout
        assert "could not be saved:" in failed_cache.stderr
        for extra in (["--masks","off"],["--padding","report"],["--locate"]):
            cache_args=["--format","json","--cache",str(image_cache),*extra]
            expected=run(image_command,["--format","json",*extra]).stdout
            missed_image=run(image_command,cache_args)
            assert missed_image.stdout==expected and "cache missed" in missed_image.stderr
            assert "reused from the cache" in run(image_command,cache_args).stderr
        def cache_round(extra=(),code=0,changes=()):
            plain=run(image_command,["--format","json",*extra],code).stdout
            if changes:
                expected=json.loads(plain)
                assert expected["inputs"][0]["figures"]["changes_since_last_build"]==[]
                expected["inputs"][0]["figures"]["changes_since_last_build"]=list(changes)
                plain=json.dumps(expected,indent=2,ensure_ascii=False,sort_keys=True)+"\n"
            cached=["--format","json","--cache",str(image_cache),*extra]
            missed=run(image_command,cached,code)
            assert missed.stdout==plain and "cache missed" in missed.stderr
            hit=run(image_command,cached,code)
            assert hit.stdout==plain and "reused from the cache" in hit.stderr
        local_settings=root/"project/.local/diff.toml"
        local_settings.write_text("schema_version=1\nsource_root='synthetic-source'\n",encoding="utf-8")
        cache_round()
        local_settings.unlink()
        pdb=root/"synthetic.pdb"; pdb.write_bytes(b"synthetic invalid PDB")
        selection=root/"selected.csv"; selection.write_text("unit,pdb\nunit,synthetic.pdb\n",encoding="utf-8")
        cache_round(["--type-pdb-map",str(selection)],3)
        stamp=pdb.stat(); os.utime(pdb,ns=(stamp.st_atime_ns,stamp.st_mtime_ns+2_000_000_000))
        cache_round(["--type-pdb-map",str(selection)],3)
        changed_object=objects/"unit.obj"; old_object=changed_object.read_bytes()
        changed=bytearray(old_object); changed[raw+1]^=1; changed_object.write_bytes(changed)
        cache_round(code=3,changes=({"symbol":"entry","name":"Entry","was":None,"now":99.5},))
        changed_object.write_bytes(old_object)
        assert not list(image_cache.rglob("*.tmp*"))
        missing=command[:-1]+[str(root/"absent.obj")]
        unavailable=json.loads(run(missing,["--format","json","--fail-under","0"],3).stdout)
        assert not unavailable["threshold_ready"] and unavailable["summary"]["code"]["target_bytes"]==6
        assert not unavailable["summary"]["analysis_complete"] and unavailable["units"][0]["object_sha256"] is None
        for extra in (("--all",),("--base-symbol","Entry"),("--rebuilt-root",str(objects))):
            run(command,extra,2)
        run(command,["--format","invalid"],1)
        run(command,["--fail-under","nan"],1)
        invalid_unit=command.copy();invalid_unit[invalid_unit.index("unit")]="missing-unit";run(invalid_unit,(),1)
        source_after={str(p.relative_to(root/"project")):p.read_bytes() for p in (root/"project").rglob("*") if p.is_file() and ".local" not in p.parts}
        assert source_before==source_after and hashlib.sha256((root/"original.exe").read_bytes()).hexdigest()==image_hash
        # A project over the old capture index limit still compares and reopens from the store.
        source=(root/"rebuilt.obj").read_bytes()
        symbol_offset,symbol_count=struct.unpack_from("<II",source,8)
        template=None
        n=0
        while n<symbol_count:
            record=source[symbol_offset+18*n:symbol_offset+18*(n+1)]
            if struct.unpack_from("<h",record,12)[0]>0 and struct.unpack_from("<H",record,14)[0]&0x30==0x20 and record[16]==2:
                template=record;break
            n+=1+record[17]
        assert template is not None
        many=bytearray(source[:symbol_offset])
        struct.pack_into("<I",many,12,1001)
        for n in range(1001):
            record=bytearray(template);record[:8]=f"S{n:04d}".encode().ljust(8,b"\0");record[17]=0
            many.extend(record)
        many.extend(source[symbol_offset+18*symbol_count:])
        many_objects=root/"many-objects";many_objects.mkdir()
        for n in range(201): (many_objects/f"{n}.obj").write_bytes(many)
        large_command=image_command.copy();large_command[-1]=str(many_objects)
        large_plain=run(large_command,["--format","json"],3)
        assert '"base_symbols": 201201' in large_plain.stdout
        large_cache=root/"large-cache"
        large_args=["--format","json","--cache",str(large_cache)]
        large_written=run(large_command,large_args,3)
        assert large_written.stdout==large_plain.stdout
        large_opened=run(large_command,large_args,3)
        assert large_opened.stdout==large_plain.stdout and "reused from the cache" in large_opened.stderr
        assert not list(large_cache.rglob("*.tmp*"))
        # Canonical report-only ignores change the full digest/settings while
        # preserving mapping identity and removing only explicit coverage.
        (root/"project/diff").mkdir()
        (root/"project/diff/ignored.csv").write_text("id,unit,target,note\nignore,unit,entry,Reviewed exclusion\n",encoding="utf-8",newline="\n")
        ignored=json.loads(run(command,["--format","json","--fail-under","0"],3).stdout)
        assert ignored["project"]["mapping_digest"]==report["project"]["mapping_digest"]
        assert ignored["project"]["project_digest"]!=report["project"]["project_digest"] and ignored["summary"]["dispositions"]["ignored"]==1
        assert ignored["settings_sha256"]!=report["settings_sha256"]
        assert ignored["summary"]["denominator"]==0 and ignored["summary"]["strict_percent"] is None
    print("diff_report_workflow: passed")

if __name__=="__main__":
    main()
