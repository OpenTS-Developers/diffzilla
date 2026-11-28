"""Explicit VC5/VC6 acceptance for MAP capture through a variant link (plan 3.3).

The "real" build links two synthetic units without /MAP. A variant link uses the
same objects and options plus /MAP, into a separate directory. The harness checks:

* /MAP is neutral for this link: the variant differs from the real image only in
  its COFF timestamp;
* linked comparison refuses the variant MAP for the real executable on its own;
* with --variant-exe and the coff_timestamp rule, it accepts the MAP and records
  the variant proof;
* a variant linked with its objects in another order is refused.

Tool paths are explicit. Outputs stay under a new work directory. Generated
executables are read as data and never run. Normal CTest does not require VC5/VC6.
"""
import argparse
import json
from pathlib import Path
import subprocess
import time

from probe_diff_toolchain import environment, run as build_command

SOURCES = {
    "a": "int table[4] = {1, 2, 3, 4};\nint first(int x) { return table[x & 3] * 3 + 1; }\n",
    "b": ("int first(int);\nextern int table[4];\n"
          "extern \"C\" int entry() { return first(1) + table[2]; }\n"),
}
COMPILE = ("/nologo", "/c", "/X", "/Zl", "/TP", "/O2", "/Gy")
LINK = ("/nologo", "/nodefaultlib", "/entry:entry", "/subsystem:console", "/fixed",
        "/base:0x400000", "/incremental:no", "/opt:noref", "/opt:noicf")


def run(args, cwd, env, accepted=(0,)):
    result = subprocess.run([str(x) for x in args], cwd=cwd, env=env, capture_output=True,
                            encoding="utf-8", errors="replace", timeout=180)
    assert result.returncode in accepted, (args, result.returncode, result.stdout, result.stderr)
    return result


def link(linker, env, directory, objects, extra=()):
    directory.mkdir()
    run([linker, *LINK, *extra, "/out:linked.exe", *[str(p) for p in objects]], directory, env)
    return directory / "linked.exe"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("compiler", "linker", "cli", "work-dir"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--bin-dir", type=Path, action="append", default=[])
    args = parser.parse_args()
    directory = args.work_dir.resolve()
    directory.mkdir(parents=True, exist_ok=False)
    compiler, linker, cli = args.compiler.resolve(), args.linker.resolve(), args.cli.resolve()
    assert all(path.is_file() for path in (compiler, linker, cli)), "Missing explicitly selected tool"
    env = environment([compiler.parent, *[p.resolve() for p in args.bin_dir]])

    objects = []
    for name, text in SOURCES.items():
        (directory / (name + ".cpp")).write_text(text, encoding="ascii", newline="\n")
        build_command([compiler, *COMPILE, "/Fo" + name + ".obj", name + ".cpp"], directory, env,
                      directory / (name + "-compile.txt"))
        objects.append(directory / (name + ".obj"))
    real = link(linker, env, directory / "real", objects)
    time.sleep(1.1)
    variant = link(linker, env, directory / "variant", objects, ("/map:linked.map",))
    time.sleep(1.1)
    reordered = link(linker, env, directory / "reordered", objects[::-1], ("/map:linked.map",))

    real_bytes, variant_bytes = real.read_bytes(), variant.read_bytes()
    stamp = int.from_bytes(real_bytes[0x3C:0x40], "little") + 8
    assert len(real_bytes) == len(variant_bytes), "/MAP changed the image size"
    differing = [n for n in range(len(real_bytes)) if real_bytes[n] != variant_bytes[n]]
    assert differing and set(differing) <= set(range(stamp, stamp + 4)), ("/MAP is not neutral", differing[:16])

    def compare(variant_exe, map_path, rules, accepted):
        command = [cli, "diff", "-", "--mode", "linked", "--image", real, "--rebuilt-exe", real,
                   "--map", map_path, "--format", "json"]
        if variant_exe:
            command += ["--variant-exe", variant_exe]
        if rules:
            command += ["--mask-rules", rules]
        return run(command, directory, env, accepted)

    alone = compare(None, directory / "variant" / "linked.map", None, (1,))
    assert "timestamp does not match" in alone.stderr, alone.stderr
    unmasked = compare(variant, directory / "variant" / "linked.map", None, (1,))
    assert "outside the PE rule masks" in unmasked.stderr, unmasked.stderr
    accepted = json.loads(compare(variant, directory / "variant" / "linked.map", "coff_timestamp", (0,)).stdout)
    proof = accepted["link_map"]["variant"]
    assert proof["rules"] == ["coff_timestamp"] and proof["excluded_bytes"] == 4, proof
    assert proof["timestamp"] == int.from_bytes(variant_bytes[stamp:stamp + 4], "little"), proof
    located = accepted["link_map"]["summary"]["initialized_symbols"]
    assert located > 0, accepted["link_map"]["summary"]
    refused = compare(reordered, directory / "reordered" / "linked.map", "coff_timestamp", (1,))
    assert "outside the PE rule masks" in refused.stderr, refused.stderr
    print(json.dumps({"map_neutral": True, "variant_alone": "refused", "variant_unmasked": "refused",
                      "variant_proven": proof, "initialized_symbols": located,
                      "reordered_variant": "refused"}, indent=2))
    print("Variant link acceptance passed: a /MAP relink of the same inputs supplies the MAP for the real "
          "executable only under the PE rule masks.")


if __name__ == "__main__":
    main()
