"""Explicit acceptance for derived VC5/VC6 toolchain environments (plan 4.10, option 1).

diffzilla derives PATH, INCLUDE and LIB from an install root without running a
shell. This developer harness checks the derivation against a real install:

* with --vcvars, it runs that setup script once under cmd (an explicit opt-in of
  this harness only) and requires every variable the script changes to equal the
  derived value;
* it compiles a source that includes <windows.h> and <stdio.h> with only the
  derived environment on top of a cleaned base, so INCLUDE must be correct.

Outputs stay under a new work directory. Nothing is linked or executed.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess

CLEAN = {"CL", "_CL_", "LINK", "_LINK_", "INCLUDE", "LIB", "LIBPATH", "MSDEVDIR", "DEVENVDIR", "MSVCDIR",
         "VCOSDIR", "VSCOMMONDIR"}


def base_environment():
    env = {k: v for k, v in os.environ.items() if k.upper() not in CLEAN}
    env["PATH"] = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    return env


def derive(cli, profile, root):
    result = subprocess.run([str(cli), "toolchain-env", str(root), "--profile", profile, "--format", "json"],
                            capture_output=True, encoding="utf-8", timeout=60)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def apply(derived, env):
    out = dict(env)
    names = {k.upper(): k for k in out}
    for variable in derived["variables"]:
        key = names.get(variable["name"].upper(), variable["name"])
        if variable["removed"]:
            out.pop(key, None)
            continue
        value = ";".join(entry["path"] for entry in variable["entries"])
        if variable["append_inherited"]:
            value += ";" + out.get(key, "")
        out.pop(key, None)
        out[variable["name"]] = value
    return out


def script_environment(script, env):
    # One explicit shell run of the vendor script, as option 2 of plan 4.10 would.
    # Without a script this is the baseline, including variables cmd adds itself.
    command = ["cmd.exe", "/d", "/c", *(["call", str(script), ">nul", "&&"] if script else []), "set"]
    result = subprocess.run(command, env=env,
                            capture_output=True, encoding="mbcs", errors="replace", timeout=60)
    assert result.returncode == 0, result.stdout + result.stderr
    return dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line and not line.startswith("="))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=("msvc5", "msvc6"), required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--vcvars", type=Path)
    args = parser.parse_args()
    directory = args.work_dir.resolve()
    directory.mkdir(parents=True, exist_ok=False)
    derived = derive(args.cli.resolve(), args.profile, args.root.resolve())
    base = base_environment()
    ours = apply(derived, base)
    report = {"profile": args.profile, "source": derived["source"],
              "missing": [e["path"] for v in derived["variables"] for e in v["entries"] if not e["exists"]]}
    if args.vcvars:
        theirs = script_environment(args.vcvars.resolve(), base)
        upper = lambda env: {k.upper(): v for k, v in env.items()}
        shell = upper(script_environment(None, base))
        mine, script, before = upper(ours), upper(theirs), upper(base)
        mine.update({k: v for k, v in shell.items() if k not in before})
        changed = {k for k in set(script) | set(shell) if script.get(k) != shell.get(k)}
        changed |= {v["name"].upper() for v in derived["variables"]}
        differing = sorted(k for k in changed if mine.get(k) != script.get(k))
        assert not differing, {k: (mine.get(k), script.get(k)) for k in differing}
        report["script_variables_checked"] = sorted(changed)
    compiler = Path(next(e["path"] for v in derived["variables"] if v["name"] == "MSVCDir"
                         for e in v["entries"])) / "BIN" / "CL.EXE"
    (directory / "probe.c").write_text("#include <windows.h>\n#include <stdio.h>\n"
                                       "int probe(void) { return (int)sizeof(OSVERSIONINFOA) + EOF; }\n",
                                       encoding="ascii", newline="\n")
    result = subprocess.run([str(compiler), "/nologo", "/c", "/W3", "probe.c"], cwd=directory, env=ours,
                            capture_output=True, encoding="mbcs", errors="replace", timeout=120)
    assert result.returncode == 0 and (directory / "probe.obj").is_file(), result.stdout + result.stderr
    report["compiled_with_derived_environment"] = True
    print(json.dumps(report, indent=2))
    print("Toolchain environment acceptance passed.")


if __name__ == "__main__":
    main()
