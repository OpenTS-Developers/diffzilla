"""Observe legacy MSVC response parsing using synthetic C sources.

Explicit local tools only. The generated COFF objects are inspected, never run.
Raw commands/logs stay in a new output directory; summary.json omits machine paths.
"""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from coff_reader import CoffObject

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tests/fixtures/diff-toolchain/response/response.c"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def cases(source, codepage):
    base = b"/DVALUE=11\r\n"
    result = [
 {'id':'basic','data':base},
 {'id':'multiline','data':b'/DVALUE=11\r\n/DVALUE=12\r\n'},
 {'id':'argument-before','data':base,'before':['/DVALUE=3']},
 {'id':'argument-after','data':base,'after':['/DVALUE=4']},
 {'id':'environment-order','data':base,'CL':'/DVALUE=21','_CL_':'/DVALUE=31'},
 {'id':'environment-response','data':base,'CL':'@environment.rsp','extra':{'environment.rsp':b'/DENV_ONLY=61'}},
 {'id':'post-environment-response','data':base,'_CL_':'@environment.rsp','extra':{'environment.rsp':b'/DENV_ONLY=62'}},
 {'id':'multiple-files','data':base,'extra':{'second.rsp':b'/DVALUE=41'},'after':['@second.rsp']},
 {'id':'nested-final','data':b'/DVALUE=11 @inner.rsp','extra':{'inner.rsp':b'/DVALUE=41'}},
 {'id':'nested-relative','name':'sub/options.rsp','data':b'@inner.rsp','extra':{'inner.rsp':b'/DVALUE=81','sub/inner.rsp':b'/DVALUE=82'}},
 {'id':'source-relative','name':'sub/options.rsp','data':b'unit.c /Foresult.obj','full':True,'extra':{'unit.c':b'int response_value=71;','sub/unit.c':b'int response_value=72;'}},
 {'id':'embedded-zero','data':b'/DVALUE=11\x00 /DVALUE=12\r\n'},
 {'id':'utf8-bom','data':b'\xef\xbb\xbf'+base},
 {'id':'utf16le-bom','data':b'\xff\xfe'+base.decode('ascii').encode('utf-16le')},
 {'id':'utf16be-bom','data':b'\xfe\xff'+base.decode('ascii').encode('utf-16be')},
 {'id':'response-name-space','data':base,'name':'options space.rsp'},
 {'id':'response-name-literal-quotes','data':base,'name':'options space.rsp','quoted':True},
 {'id':'source-output-spaces','data':b'/DVALUE=51 /Fo"object space.obj" "source space.c"','full':True},
 {'id':'text-escaped','data':r'/DVALUE=11 /DTEXT=\"two words\"'.encode('ascii')},
 {'id':'text-outer-quotes','data':r'/DVALUE=11 "/DTEXT=\"two words\""'.encode('ascii')},
]
    result.extend([
        {"id": "direct-argv", "data": b"", "no_response": True,
         "before": ["/DVALUE=11", '/DTEXT="two words"', '/DTOKEN=alpha beta']},
        {"id": "empty-token", "data": b'"" /DVALUE=11'},
        {"id": "quoted-token", "data": b'/DVALUE=11 /DTOKEN="alpha beta"'},
        {"id": "literal-quoted-token", "data": rb'/DVALUE=11 "/DTOKEN=\"alpha beta\""'},
        {"id": "doubled-quotes", "data": b'/DVALUE=11 /DTOKEN="alpha""beta"'},
        {"id": "vertical-whitespace", "data": b'/DVALUE=11\v/DENV_ONLY=23\f'},
        {"id": "quoted-newline", "data": b'/DVALUE=11 /DTOKEN="alpha\r\nbeta"'},
        {"id": "hash-environment", "data": base, "CL": "/DENV_ONLY#63"},
        {"id": "hash-response", "data": b'/DVALUE=11 /DENV_ONLY#63'},
        {"id": "output-directory", "data": rb'/DVALUE=11 /Fo"object dir\\" response.c',
         "full": True, "directories": ["object dir"]},
        {"id": "comment-looking-token", "data": b'/DVALUE=11\n# comment\n/DENV_ONLY=22'},
    ])
    result.extend([
        {"id": "zero-followed-by-line", "data": b'/DVALUE=11\0 ignored\r\n/DVALUE=12\r\n'},
        {"id": "dos-eof", "data": b'/DVALUE=11\r\n\x1a\r\n/DVALUE=12'},
        {"id": "environment-newline", "data": base, "CL": '/DTOKEN="alpha\r\nbeta"'},
        {"id": "literal-percent-reference", "data": base, "CL": "@%RSP_CASE%.rsp",
         "extra_environment": {"RSP_CASE": "expanded"},
         "extra": {"%RSP_CASE%.rsp": b'/DENV_ONLY=65', "expanded.rsp": b'/DENV_ONLY=66'}},
        {"id": "hash-environment-reference", "data": base, "CL": "@hash#name.rsp",
         "extra": {"hash#name.rsp": b'/DENV_ONLY=67', "hash=name.rsp": b'/DENV_ONLY=68'}},
        {"id": "hash-file-reference", "data": b'@hash#name.rsp /DVALUE=11',
         "extra": {"hash#name.rsp": b'/DENV_ONLY=67', "hash=name.rsp": b'/DENV_ONLY=68'}},
    ])
    result.extend([
        {"id": "environment-vertical-whitespace", "data": base, "CL": '/DENV_ONLY=73\v/DVALUE=74'},
        {"id": "quoted-carriage-return", "data": b'/DVALUE=11 /DTOKEN="alpha\rbeta"'},
        {"id": "link-parent-reference", "data": b'@input-link/../child.rsp',
         "directories": ["actual/deep"], "links": {"input-link": "actual/deep"},
         "extra": {"child.rsp": b'/DVALUE=111', "actual/child.rsp": b'/DVALUE=112'}},
    ])
    for padding in [1020, 2044, 4092, 32764]:
        result.append({"id": "long-line-" + str(padding), "data": b' ' * padding + b'"@inner file.rsp"',
                       "extra": {"inner file.rsp": b'/DVALUE=101'}})
    for letter in ["\u044f", "\u00e9", "\u3042"]:
        try:
            letter.encode("cp" + str(codepage))
        except UnicodeEncodeError:
            continue
        name = "unit-" + letter + ".c"
        result += [{"id": "nonascii-source", "data": ('"' + name + '" /Foresult.obj /DVALUE=91').encode("cp" + str(codepage)),
                    "full": True, "extra": {name: source}},
                   {"id": "nonascii-response-name", "data": base, "name": "options-" + letter + ".rsp"}]
        break
    return result


def portable_name(value):
    """Reject device names too; a fixture called 'nul' is not a directory on Windows."""
    path = Path(value)
    reserved = {"CON", "PRN", "AUX", "NUL"} | {prefix + str(n) for prefix in ["COM", "LPT"] for n in range(1, 10)}
    if not value or path.is_absolute() or "\\" in value or ":" in value:
        raise ValueError("fixture requires a portable relative path")
    for part in value.split("/"):
        if part in {"", ".", ".."} or part.endswith((".", " ")) or part.split(".")[0].upper() in reserved:
            raise ValueError("invalid fixture path component")
    return path


def object_facts(raw):
    obj = CoffObject(raw)
    result = {"sha256": sha(raw)}
    for symbol in obj.symbols:
        if symbol.section <= 0:
            continue
        name = symbol.name.removeprefix("_")
        if name not in {"response_value", "environment_only", "response_text", "token_text"}:
            continue
        data = obj.payload(obj.sections[symbol.section - 1])[symbol.value:]
        if name.endswith("text"):
            # This source explicitly declares a C string literal, not an inferred data extent.
            result[name + "_hex"] = data.split(b"\0", 1)[0].hex()
        else:
            if len(data) < 4:
                raise ValueError("truncated synthetic integer")
            result[name] = int.from_bytes(data[:4], "little", signed=True)
    return result


def environment(bins):
    result = os.environ.copy()
    for key in list(result):
        if key.upper() in {"CL", "_CL_", "LINK", "_LINK_", "INCLUDE", "LIB", "LIBPATH"}:
            del result[key]
    result["PATH"] = os.pathsep.join(str(p) for p in bins) + os.pathsep + result.get("PATH", "")
    return result


def collect(compiler, bins, output, profile):
    if os.name != "nt":
        raise RuntimeError("historical compiler observations require Windows")
    output.mkdir(parents=True, exist_ok=False)
    source = SOURCE.read_bytes()
    codepage = ctypes.windll.kernel32.GetACP()
    base_env = environment([compiler.parent, *bins])
    banner = subprocess.run([str(compiler), "/?"], cwd=output, env=base_env, capture_output=True,
                            timeout=30, creationflags=subprocess.CREATE_NO_WINDOW)
    (output / "compiler-version.log").write_bytes(banner.stdout + banner.stderr)
    match = re.search(rb"Compiler Version ([^\r\n]+)", banner.stdout + banner.stderr)
    version = match.group(1).decode("ascii") if match else "unknown"
    if not version.startswith("11." if profile == "msvc5" else "12."):
        raise ValueError("selected compiler does not match the requested observation profile")
    tools = {p.name.upper(): sha(p.read_bytes()) for p in compiler.parent.iterdir()
             if p.name.upper() in {"CL.EXE", "C1.DLL", "C1XX.DLL", "C2.EXE", "C2.DLL"}}
    summary = {"schema": 1, "profile": profile, "compiler_version": version, "tool_hashes": tools,
               "collector_sha256": sha(Path(__file__).read_bytes()), "source_sha256": sha(source),
               "coff_reader_sha256": sha((ROOT / "tools/coff_reader.py").read_bytes()),
               "ansi_codepage": codepage, "generated_outputs_executed": False, "cases": []}
    commands = []
    def publish():
        (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        (output / "observations.json").write_text(json.dumps({**summary, "commands": commands}, indent=2) + "\n", encoding="utf-8")
    for case in cases(source, codepage):
        work = output / portable_name(case["id"])
        work.mkdir()
        (work / "response.c").write_bytes(source)
        (work / "source space.c").write_bytes(source)
        for directory in case.get("directories", []):
            (work / portable_name(directory)).mkdir(parents=True, exist_ok=True)
        for link, target in case.get("links", {}).items():
            (work / portable_name(link)).symlink_to(work / portable_name(target), target_is_directory=True)
        name = case.get("name", "options.rsp")
        response_files = {} if case.get("no_response") else {name: case["data"]}
        extra_files = case.get("extra", {})
        for relative, data in {**response_files, **extra_files}.items():
            target = work / portable_name(relative)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        env = base_env.copy()
        env.update(case.get("extra_environment", {}))
        for key in ["CL", "_CL_"]:
            if key in case:
                env[key] = case[key]
        argv = ["/nologo", "/c", "/Od", "/Zl"]
        token = "@" + ('"' + name + '"' if case.get("quoted") else name)
        if case.get("full"):
            argv += [token]
        else:
            argv += ["/Foresult.obj", *case.get("before", [])]
            if not case.get("no_response"):
                argv.append(token)
            argv += [*case.get("after", []), "response.c"]
        command = [str(compiler), *argv]
        process = subprocess.run(command, cwd=work, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 timeout=30, creationflags=subprocess.CREATE_NO_WINDOW)
        (work / "compiler.log").write_bytes(process.stdout)
        row = {"id": case["id"], "argv": argv, "links": case.get("links", {}), "files": {name: data.hex() for name, data in {**response_files, **extra_files}.items()},
               "environment": {**{key: case.get(key) for key in ["CL", "_CL_"]}, **case.get("extra_environment", {})}, "exit_code": process.returncode,
               "diagnostics": sorted(set(x.decode("ascii") for x in re.findall(rb"[CD]\d{4}", process.stdout))),
               "objects": []}
        for file in sorted(work.rglob("*.obj")):
            row["objects"].append({"file": file.relative_to(work).as_posix(), **object_facts(file.read_bytes())})
        summary["cases"].append(row)
        commands.append({"case": case["id"], "argv": command, "cwd": str(work)})
        publish()
        print(profile, case["id"], process.returncode, [(x.get("response_value"), x.get("environment_only"), x.get("token_text_hex")) for x in row["objects"]], flush=True)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--bin-dir", type=Path, action="append", default=[])
    parser.add_argument("--profile", choices=["msvc5", "msvc6"], required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    collect(args.compiler.resolve(strict=True), [p.resolve(strict=True) for p in args.bin_dir], args.out.resolve(), args.profile)


if __name__ == "__main__":
    main()
