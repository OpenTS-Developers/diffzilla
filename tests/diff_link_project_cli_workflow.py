"""Captured linked mapped-definition collections and independent identity gates."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--driver",type=Path,required=True)
    parser.add_argument("--cli",type=Path,required=True)
    parser.add_argument("--type-driver",type=Path,required=True)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="diffzilla-link-project-cli-") as temporary:
        root=Path(temporary)/"case"
        subprocess.run([str(args.driver.resolve()),"--emit",str(root)],check=True,timeout=30)
        project=root/"project"
        manifest=root/"inputs.json"
        original_manifest=json.loads(manifest.read_bytes())
        original_manifest["inputs"][0].update(id="separate-input",unit="unit")
        def save(value): manifest.write_bytes((json.dumps(value)+"\n").encode("utf-8"))
        save(original_manifest)
        cli=str(args.cli.resolve())
        command=[cli,"diff",str(project),"--mode","linked","--image",str(root/"original.exe"),
                 "--rebuilt-exe",str(root/"linked.exe"),"--map",str(root/"linked.map"),"--link-inputs",str(manifest)]
        # This link differs from the original, so the masked file is not identical: exit 3.
        def run(extra=("--all",),expected=3,json_format=True):
            before={p:p.read_bytes() for p in root.rglob("*") if p.is_file()}
            result=subprocess.run([*command,*extra,*(["--format","json"] if json_format else [])],capture_output=True,timeout=45)
            assert result.returncode==expected,(result.returncode,result.stderr,result.stdout[-3000:])
            assert before=={p:p.read_bytes() for p in before},"Collection modified an existing input"
            return json.loads(result.stdout) if json_format and result.stdout else result
        switch = Path(temporary) / "switch"
        subprocess.run([str(args.type_driver.resolve()), "--emit-switch-parts", str(switch)], check=True, timeout=30)
        switch_command = [cli, "diff", str(switch / "project"), "--mode", "linked", "--image", str(switch / "original.exe"),
                          "--rebuilt-exe", str(switch / "linked.exe"), "--map", str(switch / "linked.map"),
                          "--link-inputs", str(switch / "inputs.json"), "--symbol", "opaque-switch", "--link-input", "unit",
                          "--base-symbol", "NotAStandaloneCounterpart"]
        for extra, code in (([], 0), (["--fail-under", "100"], 3)):
            result = subprocess.run([*switch_command, *extra, "--format", "json"], capture_output=True, timeout=45)
            assert result.returncode == code, result.stderr
            value = json.loads(result.stdout)["results"]["symbolic"]
            assert value["state"] == "function-storage-part" and value["function_storage_owner_id"] == "function"
            assert value["target_rva"] == 0x1024 and value["pairing_rule"] is None and value["score"] is None
            assert value["object_sha256"] == hashlib.sha256((switch / "unit.obj").read_bytes()).hexdigest()
            assert value["base_image_sha256"] == hashlib.sha256((switch / "linked.exe").read_bytes()).hexdigest()
            assert value["complete"] is False and value["placement_matches"] is None
            assert not value["gate_ready"] and not value["extent_confirmed"] and not value["rows"]
        result = subprocess.run(switch_command, capture_output=True, timeout=45, check=True)
        assert b"part of _switch" in result.stdout and b"no separate score" in result.stdout
        owner = [*switch_command[:-6], "--symbol", "function", "--link-input", "unit"]
        result = subprocess.run([*owner, "--fail-under", "100", "--format", "json"],
                                capture_output=True, timeout=45, check=True)
        owner_report = json.loads(result.stdout)
        value = owner_report["results"]["symbolic"]
        assert value["complete"] is True and value["placement_matches"] is True and value["score"] == 100
        assert value["gate_ready"] and owner_report["gate"]["symbolic"]["passed"]
        first=run()
        value=first["results"]["symbolic"]
        assert first["capability"]=="incomplete" and first["capabilities"]["symbolic_collection"]
        assert value["mode"]=="linked" and value["analysis_scope"]=="mapped-definitions" and not value["whole_image"]
        assert value["scope"]["selected_units"]==1 and value["build_identity_version"]==3
        # The data sizes come from the object, which records none, but they equal the mapped sizes and every
        # byte matches, so all four definitions are exact.
        assert value["summary"]["logical_symbols"]==4 and value["summary"]["fully_matched_logical_symbols"]==4
        assert value["gate_ready"]
        assert value["original_coverage"]["unmasked"]["matching"]==90
        assert value["original_coverage"]["unmasked"]["unmapped"]==2342
        assert value["original_coverage"]["unmasked"]["differing_or_unresolved"]==0
        assert value["linked_inputs"]["inputs"][0]["id"]=="separate-input"
        assert value["linked_inputs"]["inputs"][0]["unit"]=="unit"
        layout=value["linked_layout"]
        assert layout["compared_order_rows"]==4 and layout["moved_rows"]==3
        assert layout["order_scope"]=="selected-paired-inventory" and not layout["affects_scores"]
        assert not layout["whole_program_order"] and not layout["link_input_order"]
        callee=next(row for row in value["symbols"] if row.get("symbol_id")=="callee" and row.get("count_symbol"))
        assert callee["linked_layout"]["target"]["rva"]==0x1180
        assert callee["linked_layout"]["base"]["rva"]==0x1100
        assert callee["linked_layout"]["rva_delta"]==-0x80
        run(["--all","--fail-under","100"],expected=3)
        unit=run(["--unit","unit"])["results"]["symbolic"]
        assert not unit["scope"]["all_units"] and unit["summary"]==value["summary"]
        rows=run(["--all","--row-limit","64"])["results"]["symbolic"]
        assert rows["summary"]==value["summary"] and rows["original_coverage"]["unmasked"]["rows_complete"]
        (project/"diff").mkdir()
        (project/"diff/ignored.csv").write_bytes(b"id,unit,target,note\ndata,unit,data,Reviewed\nbss,unit,bss,Reviewed\n")
        ready=run(["--all","--fail-under","100"])
        value=ready["results"]["symbolic"]
        assert value["gate_ready"] and value["score"]==100 and ready["gate"]["passed"]
        assert ready["gate"]["symbolic"]["scope"]=="mapped-definitions"
        assert value["original_coverage"]["unmasked"]["mapped_not_compared"]==72
        assert not ready["results"]["raw_file"]["identical"]
        mixed=run(["--all","--fail-under","100","--require","raw-file"],expected=3)
        assert mixed["gate"]["symbolic"]["passed"] and not mixed["gate"]["raw_passed"]
        text=run(["--all","--fail-under","100"],json_format=False).stdout.decode("utf-8")
        assert "Linked mapped-definition collection" in text and "Require mapped-definition" in text
        # An exact pair and a conflicting saved pair cannot justify an anchor.
        pairs=project/"diff/pairs.csv"
        pairs.write_bytes(b"id,unit,target,base_symbol\ncollision,unit,callee,Entry\n")
        anchor=root/"anchor.csv"
        anchor.write_bytes(("id,image_sha256,unit,location,symbol,offset,size,side,kind,note,patch,confirmed_large\n"
            "collision,"+hashlib.sha256((root/"original.exe").read_bytes()).hexdigest()+
            ",unit,symbol,entry,1,1,both,unsolved,Reviewed,,false\n").encode("utf-8"))
        collision=run(["--all","--mask-file",str(anchor),"--fail-under","100"],expected=3)["results"]["symbolic"]
        entry=next(row for row in collision["symbols"] if row.get("symbol_id")=="entry" and row.get("count_symbol"))
        assert entry["pairing_conflict"] and entry["mask_binding"]["base"]["masked_bytes"]==0
        assert not entry["linked_layout"]["paired"] and entry["linked_layout"]["rva_delta"] is None
        assert entry["linked_layout"]["relative_order"]["inverted"] is None
        selected=run(["--symbol","entry","--link-input","separate-input","--mask-file",str(anchor)])["results"]["symbolic"]
        assert selected["masking"]["base"]["findings"][0]["state"]=="ambiguous-anchor"
        pairs.unlink()
        anchor.write_bytes(("id,image_sha256,unit,location,symbol,offset,size,side,kind,note,patch,confirmed_large\n"
            "whole-function,"+hashlib.sha256((root/"original.exe").read_bytes()).hexdigest()+
            ",unit,symbol,callee,0,1,both,unsolved,Reviewed,,false\n").encode("utf-8"))
        covered=run(["--all","--mask-file",str(anchor)])["results"]["symbolic"]["original_coverage"]
        assert covered["unmasked"]["matching"]==18 and covered["effective"]["matching"]==17
        assert covered["effective"]["excluded"]==1

        # Explicit IDs are independent. Omitting the unit never implies a binding.
        changed=json.loads(json.dumps(original_manifest));del changed["inputs"][0]["unit"];save(changed)
        unbound=run(["--all","--fail-under","100"],expected=3)["results"]["symbolic"]
        assert unbound["linked_inputs"]["unbound_inputs"]==1 and not unbound["gate_ready"]
        for unit_id in ("unknown-unit",1,""):
            changed=json.loads(json.dumps(original_manifest));changed["inputs"][0]["unit"]=unit_id;save(changed)
            run(expected=1)
        save(original_manifest)
        # Selected cross-input comparisons keep own masks, without treating a
        # foreign binding as the original target unit's emitted layout.
        changed=json.loads(json.dumps(original_manifest));changed["inputs"][0]["unit"]="foreign-unit";save(changed)
        anchor.write_bytes(("id,image_sha256,unit,location,symbol,offset,size,side,kind,note,patch,confirmed_large\n"
            "own,"+hashlib.sha256((root/"original.exe").read_bytes()).hexdigest()+
            ",unit,symbol,entry,1,1,both,unsolved,Reviewed,,false\n").encode("utf-8"))
        cross=run(["--symbol","entry","--link-input","separate-input","--mask-file",str(anchor)])["results"]["symbolic"]
        assert cross["masking"]["target"]["masked_bytes"]==1 and cross["masking"]["base"]["masked_bytes"]==1
        save(original_manifest)
        # Unbound extra objects remain visible and prevent a complete collection.
        changed=json.loads(json.dumps(original_manifest))
        changed["inputs"].append({"id":"unassigned","path":"unit.obj","map_object":"other.obj"})
        save(changed)
        extra=run(["--all","--fail-under","100"],expected=3)["results"]["symbolic"]
        assert extra["linked_inputs"]["unbound_inputs"]==1 and extra["score"]==100 and not extra["comparison_complete"]
        save(original_manifest)
        # A mask cannot supply missing object equations or linked provenance.
        image=root/"linked.exe";baseline=image.read_bytes();wrong=bytearray(baseline);wrong[0x201]^=1;image.write_bytes(wrong)
        mask=root/"masks.csv"
        mask.write_bytes(("id,image_sha256,unit,location,symbol,offset,size,side,kind,note,patch,confirmed_large\n"
            "wrong,"+hashlib.sha256((root/"original.exe").read_bytes()).hexdigest()+",unit,file,,513,4,base,unsolved,Reviewed,,false\n").encode("utf-8"))
        bad=run(["--all","--mask-file",str(mask),"--fail-under","100"],expected=3)["results"]["symbolic"]
        entry=next(row for row in bad["symbols"] if row.get("symbol_id")=="entry" and row.get("count_symbol"))
        assert entry["unavailable_fields"]==1 and entry["state"]=="incomplete" and not bad["gate_ready"]
        image.write_bytes(baseline)
        # Same no-overwrite contract as the other native report modes.
        output=root/"result.json"
        run(["--all","--report",str(output)])
        saved=output.read_bytes()
        run(["--all","--report",str(output)],expected=1)
        assert output.read_bytes()==saved
        for flags in (["--all","--symbol","entry"],["--all","--unit","unit"],["--all","--link-input","separate-input"],
                      ["--all","--base-symbol","Entry"]):
            run(flags,expected=2)
        standalone=[*command];standalone[2]="-"
        result=subprocess.run([*standalone,"--all"],capture_output=True,timeout=30)
        assert result.returncode==2
        # Whole-file masks keep raw verdicts and translate stable symbol IDs.
        almost=root/"almost-original.exe"
        changed=bytearray((root/"original.exe").read_bytes());changed[0x380]=0xcc;almost.write_bytes(changed)
        whole_mask=root/"whole-symbol.csv"
        def whole_decision(side="target",offset=0):
            whole_mask.write_bytes(("id,image_sha256,unit,location,symbol,offset,size,side,kind,note,patch,confirmed_large\n"
                "callee,"+hashlib.sha256((root/"original.exe").read_bytes()).hexdigest()+
                ",unit,symbol,callee,"+str(offset)+",1,"+side+",unsolved,Reviewed,,false\n").encode("utf-8"))
        whole_command=[cli,"diff",str(project),"--mode","linked","--image",str(root/"original.exe"),
                       "--rebuilt-exe",str(almost),"--mask-file",str(whole_mask),"--format","json"]
        def whole_run(extra=(),expected=0):
            before={p:p.read_bytes() for p in root.rglob("*") if p.is_file()}
            result=subprocess.run([*whole_command,*extra],capture_output=True,timeout=45)
            assert result.returncode==expected,(result.returncode,result.stderr,result.stdout[-3000:])
            assert before=={p:p.read_bytes() for p in before},"Whole-file masking changed an existing input"
            return json.loads(result.stdout)
        whole_decision()
        value=whole_run(["--require","masked-file"])
        assert value["results"]["raw_file"]["identical"] is False and value["results"]["raw_image"]["identical"] is False
        assert value["results"]["masked_file"]["identical"] is True and value["results"]["masked_file"]["excluded_bytes"]==1
        assert value["capabilities"]["symbol_masks"] and value["masking"]["binding_version"]==2
        assert value["masking"]["target"]["file_spans"]==[{"offset":0x380,"size":1}]
        source=value["masking"]["symbol_source"]
        encoded=json.dumps(source,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode("utf-8")
        assert hashlib.sha256(encoded).hexdigest()==value["masking"]["symbol_source_identity"]
        assert source["map_sha256"] is None
        whole_run(["--require","raw-file"],expected=3)
        whole_run(["--masks","off","--require","masked-file"],expected=3)
        whole_decision(offset=1)
        stale=whole_run(["--require","masked-file"],expected=3)
        assert stale["masking"]["target"]["findings"][0]["state"]=="outside-anchor"
        # Base-side masks use the provided link's layout, independently of rows.
        layout_map=root/"same-layout.map"
        text=(root/"linked.map").read_bytes().decode("utf-8")
        for old,new in [("0001:00000100 Callee 00401100","0001:00000180 Callee 00401180"),
                        ("0003:00000000 Data 00403000","0003:00000100 Data 00403100"),
                        ("0003:00000200 Bss 00403200","0003:00000300 Bss 00403300"),
                        ("00000240H .data DATA","00000380H .data DATA")]:
            assert old in text;text=text.replace(old,new)
        layout_map.write_bytes(text.encode("utf-8"))
        layout_inputs=root/"same-layout-inputs.json"
        layout_inputs.write_bytes((json.dumps(original_manifest)+"\n").encode("utf-8"))
        whole_decision(side="base")
        value=whole_run(["--map",str(layout_map),"--link-inputs",str(layout_inputs),"--require","masked-file","--row-limit","0"])
        assert value["results"]["masked_file"]["identical"] and value["masking"]["base"]["masked_file_bytes"]==1
        assert value["masking"]["base"]["file_spans"]==[{"offset":0x380,"size":1}]
        assert value["masking"]["target"]["masked_file_bytes"]==0
        typed=Path(temporary)/"types"
        subprocess.run([str(args.type_driver.resolve()),"--emit-types",str(typed)],check=True,timeout=30)
        type_command=[cli,"diff",str(typed/"sized-project"),"--mode","linked","--all","--image",str(typed/"original.exe"),
                      "--rebuilt-exe",str(typed/"linked.exe"),"--map",str(typed/"linked.map"),"--link-inputs",str(typed/"inputs.json"),
                      "--format","json","--type-pdb-map"]
        before={p:p.read_bytes() for p in typed.rglob("*") if p.is_file()}
        result=subprocess.run([*type_command,str(typed/"types.csv")],capture_output=True,timeout=45)
        assert result.returncode==3,(result.stderr,result.stdout[-3000:])
        data=json.loads(result.stdout)["results"]["symbolic"]
        assert data["units"][0]["base_type_evidence"]["source"]=="resolved-type-server"
        assert any(row.get("symbol_id")=="record" and row.get("data_scope")=="record" for row in data["symbols"])
        result=subprocess.run([*type_command,str(typed/"wrong.csv"),"--fail-under","0"],capture_output=True,timeout=45)
        assert result.returncode==3 and not json.loads(result.stdout)["results"]["symbolic"]["gate_ready"]
        assert before=={p:p.read_bytes() for p in before}
    print("Linked mapped collections, explicit bindings, coverage inventory and independent gates passed.")


if __name__=="__main__":
    main()
