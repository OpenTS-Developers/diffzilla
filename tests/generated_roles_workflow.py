"""Generated-symbol roles reviewed from raw names and recorded by explicit choice.

Maps compiler-generated spellings over the authored synthetic image and checks
that generated-roles proposes a role and a spelled owner only when exactly one
symbol of the owner kind is named, records nothing without explicit --symbol
IDs, refuses symbols without a proposal, validates owners through edits, and
annotates diff rows without changing their score. No PE is executed.
"""
import argparse
import csv
import io
import json
from pathlib import Path
import sys as _sys
_sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import project_format  # noqa: E402  (derived schema and features, as the tool reads them)
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from support.synthetic_fixture import image_bytes


def request(digest, operations, description="roles"):
    text = f'schema_version = 1\ndescription = "{description}"\nbase_digest = "{digest}"\n'
    for operation in operations:
        text += "\n[[edit]]\n" + "".join(f"{k} = {'true' if v is True else v if isinstance(v, int) else json.dumps(v)}\n"
                                          for k, v in operation.items())
    return text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--driver", type=Path, required=True)
    args = parser.parse_args()
    cli = args.cli.resolve()
    with tempfile.TemporaryDirectory(prefix="diffzilla-generated-roles-") as directory:
        root = Path(directory)
        image = root / "image.exe"
        image.write_bytes(image_bytes())

        def run(*arguments, code=0):
            result = subprocess.run([str(cli), *map(str, arguments)], capture_output=True, text=True,
                                    encoding="utf-8", timeout=120)
            assert result.returncode == code, (arguments, result.returncode, result.stdout[-800:], result.stderr[-800:])
            return result

        def digest(project):
            return next(line.split()[-1] for line in run("inspect", project).stdout.splitlines()
                        if line.startswith("Mapping snapshot"))

        def edit(project, operations, code=0):
            path = root / "request.toml"
            path.write_text(request(digest(project), operations), encoding="utf-8", newline="\n")
            return run("edit", project, "--changes", path, code=code)

        def roles(project):
            return {r["entity"]: (r["id"], json.loads(r["detail"]))
                    for p in project.glob("evidence/*.csv")
                    for r in csv.DictReader(io.StringIO(p.read_text(encoding="utf-8")))
                    if r["kind"] == "generated-role-v1"}

        project = root / "project"
        run("new", project, "--image", image)
        sections = {line.split(",")[1]: line.split(",")[0]
                    for line in (project / "sections.csv").read_text().splitlines()[1:]}
        symbol = lambda id, name, rva, kind, contribution: {
            "op": "symbol", "id": id, "add": True, "name": name, "contribution": contribution, "rva": rva,
            "binding": "external", "kind": kind}
        edit(project, [
            {"op": "module", "id": "m", "add": True, "name": "Roles", "object_path": "roles.obj"},
            {"op": "contribution", "id": "t", "add": True, "module": "m", "section": sections[".text"],
             "rva": 0x1000, "size": 0x100, "kind": "code"},
            {"op": "contribution", "id": "c", "add": True, "module": "m", "section": sections[".data"],
             "rva": 0x4000, "size": 0x100, "kind": "data"},
            symbol("f", "?f@@YAXXZ", 0x1000, "function", "t"),
            symbol("g", "?g@@YAXXZ", 0x1040, "function", "t"),
            symbol("catch", "__catch$?g@@YAXXZ$0", 0x1050, "function", "t"),
            symbol("init", "??__Ev@@YAXXZ", 0x1060, "function", "t"),
            symbol("init_u", "??__Eu@@YAXXZ", 0x1070, "function", "t"),
            symbol("term", "??__Fw@@YAXXZ", 0x1080, "function", "t"),
            symbol("local", "?x@?1??f@@YAXXZ@4HA", 0x4000, "data", "c"),
            symbol("info", "__ehfuncinfo$?f@@YAXXZ", 0x4010, "data", "c"),
            symbol("sg", "$SG1234", 0x4020, "data", "c"),
            symbol("v", "?v@@3HA", 0x4030, "data", "c"),
            symbol("u3", "?u@@3HA", 0x4040, "data", "c"),
            symbol("u2", "?u@@2HA", 0x4044, "data", "c"),
            symbol("plain", "_plain", 0x4048, "data", "c")])

        # Without --preview or --symbol nothing is recorded.
        before = run("generated-roles", project, code=2)
        assert "requires --symbol" in before.stderr and not roles(project), before
        preview = run("generated-roles", project, "--preview").stdout
        expected = {"local": "static-local owner f", "info": "eh-data owner f", "catch": "eh-funclet owner g",
                    "sg": "string-literal", "init": "initializer owner v"}
        for key, text in expected.items():
            assert any(line.startswith(f"proposed {key} ") and line.endswith(text) for line in preview.splitlines()), \
                (key, preview)
        assert "needs-owner init_u ??__Eu@@YAXXZ initializer: 2 mapped symbols could own it" in preview, preview
        assert "needs-owner term ??__Fw@@YAXXZ terminator: no mapped symbol" in preview, preview
        assert "plain" not in preview and "7 generated symbols: 5 proposed" in preview, preview
        assert not roles(project), "A preview recorded roles"
        controls = 3

        # A symbol without a proposal is refused; an unknown ID too.
        assert "no generated-role proposal" in run("generated-roles", project, "--symbol", "term", code=1).stderr
        assert "out-of-scope" in run("generated-roles", project, "--symbol", "nope", code=1).stderr
        assert not roles(project)
        controls += 2

        run("generated-roles", project, "--symbol", "local,info,catch,sg")
        recorded = roles(project)
        assert {k: (v[1]["role"], v[1]["owner"]) for k, v in recorded.items()} == {
            "local": ("static-local", "f"), "info": ("eh-data", "f"), "catch": ("eh-funclet", "g"),
            "sg": ("string-literal", "")}, recorded
        assert project_format.derived_manifest(project)["required_features"].get("generated-symbol-roles") == 1, "Feature not derived"
        run("check", project)
        again = run("generated-roles", project, "--preview").stdout
        assert "1 proposed, 4 recorded" in again, again

        # Reviewed edits: a terminator owner must be a data symbol.
        source = next(csv.DictReader(io.StringIO((project / "sources.csv").read_text())))["id"]
        refused = edit(project, [{"op": "generated-role", "id": "role-term", "add": True, "symbol": "term",
                        "role": "terminator", "owner": "f", "provenance": source + ":1"}], code=1).stderr
        assert "owner must be an existing data symbol" in refused, refused
        edit(project, [{"op": "generated-role", "id": "role-u", "add": True, "symbol": "init_u",
                        "role": "initializer", "owner": "u3", "provenance": "manual:1"}], code=1)  # no source row
        edit(project, [{"op": "generated-role", "id": "role-u", "add": True, "symbol": "init_u",
                        "role": "initializer", "owner": "u3", "provenance": source + ":1"}])
        assert roles(project)["init_u"][1] == {"version": 1, "role": "initializer", "owner": "u3"}
        assert "1 proposed, 5 recorded" in run("generated-roles", project, "--preview").stdout
        # Removing an owner that a role names is refused; removing the role is not.
        refused = edit(project, [{"op": "symbol", "id": "u3", "remove": True}], code=1).stderr
        assert "generated role" in refused, refused
        edit(project, [{"op": "generated-role", "id": "role-u", "remove": True}])
        assert "init_u" not in roles(project)
        run("check", project)
        controls += 4

        # The dynamic-initializer table names initializers whose names spell
        # nothing; each one's single data target owns it, and the function it
        # passes to atexit is its terminator.
        table = root / "table"
        run("new", table, "--image", image)
        sections = {line.split(",")[1]: line.split(",")[0]
                    for line in (table / "sections.csv").read_text().splitlines()[1:]}
        sized = lambda id, name, rva, kind, contribution, size: {**symbol(id, name, rva, kind, contribution), "size": size}
        reloc = lambda id, contribution, source, kind, target, observed: {
            "op": "relocation", "id": id, "add": True, "contribution": contribution, "source": source, "kind": kind,
            "target": target, "addend": 0, "observed_target": observed, "state": "accepted"}
        edit(table, [
            {"op": "module", "id": "m", "add": True, "name": "Startup", "object_path": "startup.obj"},
            {"op": "contribution", "id": "t", "add": True, "module": "m", "section": sections[".text"],
             "rva": 0x1000, "size": 0x100, "kind": "code"},
            {"op": "contribution", "id": "c", "add": True, "module": "m", "section": sections[".data"],
             "rva": 0x4000, "size": 0x100, "kind": "data"},
            sized("init", "sub_1000", 0x1000, "function", "t", 0x20),
            sized("term", "sub_1040", 0x1040, "function", "t", 0x10),
            sized("bare", "sub_1060", 0x1060, "function", "t", 0x10),
            sized("exit", "_atexit", 0x1080, "function", "t", 0x10),
            sized("first", "___xc_a", 0x4000, "data", "c", 4),
            sized("last", "___xc_z", 0x4010, "data", "c", 4),
            sized("cell", "_cell", 0x4020, "data", "c", 4),
            # A slot function that only calls an unsized helper (its extent ends
            # at the next symbol); the helper writes one variable and passes
            # another to a constructor next to a string literal.
            sized("outer", "_$E3", 0x10a0, "function", "t", 5),
            symbol("helper", "_$E2", 0x10b0, "function", "t"),
            sized("ctor", "??0Cell@@QAE@XZ", 0x10d0, "function", "t", 0x10),
            sized("other", "_other", 0x4030, "data", "c", 4),
            sized("text", "??_C@_03ABC@x?$AA@", 0x4040, "data", "c", 4),
            sized("cell2", "_cell2", 0x4050, "data", "c", 4),
            reloc("slot3", "c", 0x400c, "dir32", "outer", 0x10a0),
            reloc("into", "t", 0x10a1, "rel32", "helper", 0x10b0),
            reloc("write", "t", 0x10b2, "dir32", "other", 0x4030),
            reloc("literal", "t", 0x10b8, "dir32", "text", 0x4040),
            reloc("object", "t", 0x10c0, "dir32", "cell2", 0x4050),
            reloc("construct", "t", 0x10c5, "rel32", "ctor", 0x10d0),
            reloc("slot1", "c", 0x4004, "dir32", "init", 0x1000),
            reloc("slot2", "c", 0x4008, "dir32", "bare", 0x1060),
            reloc("this", "t", 0x1004, "dir32", "cell", 0x4020),
            reloc("push", "t", 0x100a, "dir32", "term", 0x1040),
            reloc("call", "t", 0x1010, "rel32", "exit", 0x1080)])
        preview = run("generated-roles", table, "--preview").stdout
        assert "proposed init sub_1000 initializer owner cell: registered in the __xc_a..__xc_z initializer table" \
            in preview, preview
        assert "proposed term sub_1040 terminator owner cell: registered with atexit by an initializer" in preview, preview
        assert "needs-owner bare sub_1060 initializer" in preview and " exit _atexit " not in preview, preview
        assert "proposed outer _$E3 initializer owner cell2: registered in the __xc_a..__xc_z initializer table; " \
            "owner is the object its constructor call receives" in preview, preview
        assert "5 generated symbols: 4 proposed" in preview, preview  # with the string literal
        run("generated-roles", table, "--symbol", "init,term")
        assert {k: (v[1]["role"], v[1]["owner"]) for k, v in roles(table).items()} == {
            "init": ("initializer", "cell"), "term": ("terminator", "cell")}, roles(table)
        run("check", table)
        controls += 3

        # Saved manual pairs: an unnamed mapped symbol paired with a rebuilt
        # compiler spelling takes its role, and the owner the spelling names
        # can be found through another pair.
        paired = root / "paired"
        run("new", paired, "--image", image)
        sections = {line.split(",")[1]: line.split(",")[0]
                    for line in (paired / "sections.csv").read_text().splitlines()[1:]}
        edit(paired, [
            {"op": "module", "id": "m", "add": True, "name": "Paired", "object_path": "paired.obj"},
            {"op": "contribution", "id": "t", "add": True, "module": "m", "section": sections[".text"],
             "rva": 0x1000, "size": 0x100, "kind": "code"},
            {"op": "contribution", "id": "c", "add": True, "module": "m", "section": sections[".data"],
             "rva": 0x4000, "size": 0x100, "kind": "data"},
            sized("h", "sub_1000", 0x1000, "function", "t", 0x10),
            sized("text", "data_4000", 0x4000, "data", "c", 4),
            sized("info", "data_4010", 0x4010, "data", "c", 0x10),
            sized("real", "data_4020", 0x4020, "data", "c", 8),
            sized("named", "?named@@3HA", 0x4030, "data", "c", 4)])
        (paired / "diff").mkdir()
        (paired / "diff/pairs.csv").write_text(
            "id,unit,target,base_symbol\np-h,m,h,?h@@YAXXZ\np-text,m,text,??_C@_03ABC@x?$AA@\n"
            "p-info,m,info,__ehfuncinfo$?h@@YAXXZ\np-real,m,real,$T1234\np-named,m,named,$SG55\n",
            encoding="utf-8", newline="\n")
        preview = run("generated-roles", paired, "--preview").stdout
        assert "proposed text data_4000 string-literal: paired with rebuilt ??_C@_03ABC@x?$AA@" in preview, preview
        assert "proposed info data_4010 eh-data owner h: paired with rebuilt __ehfuncinfo$?h@@YAXXZ" in preview, preview
        # $T is a float literal only under VC5; a decorated source name is
        # reported rather than proposed.
        assert " real " not in preview and "3 generated symbols: 2 proposed, 0 recorded, 1 conflicting" in preview, preview
        assert "conflict named ?named@@3HA string-literal: mapped with a source name; paired with rebuilt $SG55" in preview, preview
        run("generated-roles", paired, "--symbol", "text,info")
        # Declare the VC5 toolchain.
        project_file = paired / "project.toml"
        toml = project_file.read_text(encoding="utf-8")
        assert "[required_features]" not in toml and "[toolchain]" not in toml, toml
        toml += '\n[toolchain]\ncompiler = "msvc5"\n'
        project_file.write_text(toml, encoding="utf-8", newline="\n")
        vc5 = run("generated-roles", paired, "--preview").stdout
        assert "proposed real data_4020 float-literal: paired with rebuilt $T1234" in vc5, vc5
        run("generated-roles", paired, "--symbol", "real")
        assert {k: (v[1]["role"], v[1]["owner"]) for k, v in roles(paired).items()} == {
            "text": ("string-literal", ""), "info": ("eh-data", "h"), "real": ("float-literal", "")}, roles(paired)
        run("check", paired)
        controls += 3

        # Export naming: a paired compiler spelling becomes the name, a ??_C@
        # string that starts an allocation of its own makes it COMDAT, and a
        # numbered $SG literal becomes local unless another module references it.
        def rows(project, table):
            files = [p for p in project.rglob("*.csv") if p.name.startswith(table) or p.parent.name == table]
            return {r["id"]: r for p in files for r in csv.DictReader(io.StringIO(p.read_text(encoding="utf-8")))}

        naming = run("generated-roles", paired, "--export-naming", "--preview").stdout
        assert "3 symbols with a generated role: 2 proposed, 1 current, 0 refused" in naming, naming
        assert "proposed text data_4000 string-literal rename ??_C@_03ABC@x?$AA@: its allocation c also defines " \
            in naming and "split it first" in naming, naming
        assert "proposed info data_4010 eh-data rename __ehfuncinfo$?h@@YAXXZ\n" in naming, naming
        assert "requires --symbol" in run("generated-roles", paired, "--export-naming", code=2).stderr
        edit(paired, [
            {"op": "split", "id": "c", "at": 0x4010, "tail": "c2"},
            symbol("sg", "$SG77", 0x4040, "data", "c2"),
            symbol("sg2", "$SG78", 0x4044, "data", "c2"),
            {"op": "module", "id": "m2", "add": True, "name": "Other", "object_path": "other.obj"},
            {"op": "contribution", "id": "t2", "add": True, "module": "m2", "section": sections[".text"],
             "rva": 0x1100, "size": 0x10, "kind": "code"},
            {"op": "relocation", "id": "r-sg2", "add": True, "contribution": "t2", "source": 0x1100, "kind": "dir32",
             "target": "sg2", "addend": 0, "state": "accepted"}])
        run("generated-roles", paired, "--symbol", "sg,sg2")
        naming = run("generated-roles", paired, "--export-naming", "--preview").stdout
        assert "proposed text data_4000 string-literal rename ??_C@_03ABC@x?$AA@ comdat c\n" in naming, naming
        assert "proposed sg $SG77 string-literal binding local\n" in naming, naming
        assert "refused sg2 $SG78 string-literal: a local $SG78 cannot be referenced from module m2" in naming, naming
        assert "no export-naming proposal" in \
            run("generated-roles", paired, "--export-naming", "--symbol", "sg2", code=1).stderr
        run("generated-roles", paired, "--export-naming", "--symbol", "text,sg")
        symbols = rows(paired, "symbols")
        assert symbols["text"]["name"] == "??_C@_03ABC@x?$AA@" and symbols["sg"]["binding"] == "local", symbols
        assert symbols["info"]["name"] == "data_4010" and symbols["sg2"]["binding"] == "external", symbols
        assert rows(paired, "contribs")["c"]["comdat"] == "true" and rows(paired, "contribs")["c2"]["comdat"] != "true"
        run("check", paired)
        # Applied proposals are current now; the unapplied rename stays proposed.
        after = run("generated-roles", paired, "--export-naming", "--module", "m", "--preview").stdout
        assert "proposed info " in after and " text " not in after and " sg " not in after, after
        controls += 4

        # Content pairing: an unnamed mapped literal pairs with the rebuilt
        # literal of its unit whose bytes agree, without a saved pair. The
        # rebuilt object here is the module's own export under the compiler name.
        content = root / "content"
        run("new", content, "--image", image)
        sections = {line.split(",")[1]: line.split(",")[0]
                    for line in (content / "sections.csv").read_text().splitlines()[1:]}
        literal = "??_C@_0BL@ABCD@Synthetic?$AA@"
        edit(content, [
            {"op": "module", "id": "m", "add": True, "name": "Content", "object_path": "content.obj"},
            {"op": "contribution", "id": "r", "add": True, "module": "m", "section": sections[".rdata"],
             "rva": 0x3000, "size": 0x20, "kind": "rodata"},
            {"op": "contribution", "id": "d", "add": True, "module": "m", "section": sections[".data"],
             "rva": 0x4054, "size": 4, "kind": "data"},
            sized("lit", literal, 0x3000, "data", "r", 0x1B),
            sized("magic", "data_4054", 0x4054, "data", "d", 4)])
        run("export", content, "--image", image, "--out", root / "content-out", "--module", "m")
        rebuilt = root / "rebuilt"
        rebuilt.mkdir()
        shutil.copyfile(next((root / "content-out").rglob("*.obj")), rebuilt / "content.obj")
        edit(content, [{"op": "symbol", "id": "lit", "name": "data_3000"}])
        assert " lit " not in run("generated-roles", content, "--preview").stdout
        by_content = ["--image", image, "--rebuilt-root", rebuilt]
        preview = run("generated-roles", content, *by_content, "--preview").stdout
        assert "1 literals paired by content, 0 ambiguous" in preview, preview
        assert f"proposed lit data_3000 string-literal: content matches rebuilt {literal}" in preview, preview
        assert " magic " not in preview, preview
        run("generated-roles", content, *by_content, "--symbol", "lit")
        naming = run("generated-roles", content, "--export-naming", *by_content, "--preview").stdout
        assert f"proposed lit data_3000 string-literal rename {literal} comdat r\n" in naming, naming
        # A rebuilt unit that cannot be read is reported, not guessed.
        (rebuilt / "content.obj").write_bytes(b"not an object")
        broken = run("generated-roles", content, *by_content, "--preview").stdout
        assert "0 literals paired by content" in broken and "unread unit of module m" in broken, broken
        controls += 3

        # Diff rows carry the recorded role; the score is unchanged.
        fixture = root / "fixture"
        subprocess.run([str(args.driver.resolve()), "--emit-fixture", str(fixture)], check=True, capture_output=True,
                       timeout=60)
        live = root / "live"
        shutil.copytree(fixture / "generated-project", live)
        sections = {line.split(",")[1]: line.split(",")[0]
                    for line in (live / "sections.csv").read_text().splitlines()[1:]}
        diff = [cli, "diff", live, "--image", fixture / "original.exe", "--rebuilt-object", fixture / "generated.obj",
                "--unit", "unit", "--format", "json"]
        baseline = json.loads(run(*diff[1:]).stdout)
        entry = next(x for x in baseline["symbols"] if x.get("symbol_id") == "entry")
        assert "generated_role" not in entry and baseline["capabilities"]["generated_roles"], entry
        assert baseline["progress"]["generated_with_owner"] == 0 and \
            baseline["progress"]["symbols"] == baseline["summary"]["logical_symbols"], baseline["progress"]
        edit(live, [{"op": "contribution", "id": "dat", "add": True, "module": "unit", "section": sections[".data"],
                     "rva": 0x3000, "size": 4, "kind": "data"},
                    symbol("global", "?global@@3HA", 0x3000, "data", "dat")])
        assert "proposed entry ??__Eglobal@@YAXXZ initializer owner global" in \
            run("generated-roles", live, "--preview").stdout
        run("generated-roles", live, "--symbol", "entry")
        report = json.loads(run(*diff[1:], code=3).stdout)  # The rebuilt object does not define global.
        entry = next(x for x in report["symbols"] if x.get("symbol_id") == "entry")
        assert entry["generated_role"]["role"] == "initializer" and entry["generated_role"]["owner_symbol_id"] == "global"
        assert entry["strict_percent"] == 100, entry
        controls += 1
        # Progress counts the initializer with its variable: one symbol fewer, and
        # the variable's row is matched only if the initializer's is too.
        owner = next(x for x in report["symbols"] if x.get("symbol_id") == "global")
        summary, progress = report["summary"], report["progress"]
        assert progress["generated_with_owner"] == 1 and progress["symbols"] == summary["logical_symbols"] - 1, \
            (progress, summary["logical_symbols"])
        both = owner["state"] == "exact" and entry["state"] == "exact"
        assert progress["fully_matched_symbols"] == summary["fully_matched_logical_symbols"] - (1 if entry["state"] == "exact" else 0) \
            - (1 if owner["state"] == "exact" and not both else 0), (progress, summary, owner["state"], entry["state"])
        assert report["units"][0]["progress"] == progress, report["units"][0]["progress"]
        controls += 1
    print(f"Generated roles: spelled owners proposed and recorded only by explicit choice; {controls} controls passed")


if __name__ == "__main__":
    main()
