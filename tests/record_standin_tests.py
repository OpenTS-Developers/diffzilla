import argparse
import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--standin", type=Path, required=True)
    parser.add_argument("--fake-tool", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--cmake", type=Path, required=True)
    parser.add_argument("--cmake-generator", required=True)
    args = parser.parse_args()
    # Not under TEMP: MSBuild's up-to-date check ignores files there.
    with tempfile.TemporaryDirectory(prefix="diffzilla-record-", dir=Path.cwd()) as temporary:
        root = Path(temporary)
        standins, real, work = root / "stand-ins", root / "real tools", root / "work dir"
        for directory in (standins, real, work):
            directory.mkdir()
        for tool in ("cl.exe", "link.exe", "lib.exe", "ml.exe"):
            shutil.copyfile(args.standin, standins / tool)
            shutil.copyfile(args.fake_tool, real / tool)
        shutil.copyfile(args.standin, standins / "rc.exe")
        log = root / "invocations.jsonl"
        (work / "options.rsp").write_bytes(b"\xff\xfe" + '/O2 "my file.c"'.encode("utf-16-le"))
        (work / "link.rsp").write_bytes(b"/OUT:game.exe first.obj second.obj")
        environment = dict(os.environ, DIFFZILLA_RECORD_LOG=str(log), DIFFZILLA_RECORD_REAL=str(real), CL="/W3",
                           DIFFZILLA_FAKE_EXIT="0")
        environment.pop("_CL_", None)

        def run(tool, tail, code=0, env=None):
            line = f'"{standins / tool}" {tail}'
            result = subprocess.run(line, cwd=work, env=env or environment, capture_output=True, text=True,
                                    encoding="utf-8", errors="replace", timeout=60)
            assert result.returncode == code, (result.returncode, result.stdout, result.stderr)
            return result

        def records():
            return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []

        tail = r'/nologo @options.rsp "/DNAME=\"x y\"" /c'
        compiled = run("cl.exe", tail)
        # The real tool receives the original tail unchanged, after its own quoted path.
        assert f'FAKE-TOOL["{real / "cl.exe"}" {tail}]' in compiled.stdout, compiled.stdout
        [record] = records()
        assert record["schema"] == "diffzilla.tool-invocation" and record["version"] == 1 and record["tool"] == "cl"
        assert record["command_line"] == tail and record["exit_code"] == 0
        assert record["arguments"] == ["/nologo", "@options.rsp", '/DNAME="x y"', "/c"], record["arguments"]
        assert Path(record["directory"]) == work and Path(record["real"]) == real / "cl.exe"
        [response] = record["response_files"]
        assert response["encoding"] == "utf-16le" and response["text"] == '/O2 "my file.c"'
        assert Path(response["path"]) == work / "options.rsp"
        assert record["environment"]["CL"] == "/W3" and record["environment"]["_CL_"] is None

        linked = run("link.exe", "@link.rsp /DEBUG", code=0)
        assert "FAKE-TOOL" in linked.stdout
        link = records()[1]
        assert link["tool"] == "link" and link["response_files"][0]["encoding"] == "ansi"
        assert link["response_files"][0]["text"] == "/OUT:game.exe first.obj second.obj"

        # The real tool's exit status is the stand-in's, and it is recorded.
        run("cl.exe", "/c broken.c", code=5, env=dict(environment, DIFFZILLA_FAKE_EXIT="5"))
        assert records()[2]["exit_code"] == 5
        missing = run("cl.exe", "@absent.rsp", code=0)
        assert records()[3]["response_files"][0]["error"] == "unreadable" and "FAKE-TOOL" in missing.stdout

        # Parallel invocations append whole records.
        line = f'"{standins / "cl.exe"}" /c parallel.c'
        processes = [subprocess.Popen(line, cwd=work, env=environment, stdout=subprocess.DEVNULL) for _ in range(8)]
        assert all(process.wait(timeout=60) == 0 for process in processes)
        assert len(records()) == 12 and all(r["arguments"] == ["/c", "parallel.c"] for r in records()[4:])
        run("lib.exe", "/OUT:video.lib second.obj first.obj")
        run("ml.exe", "/c /Foasm\\ blit.asm", env=dict(environment, ML="/coff"))
        assert [r["tool"] for r in records()[12:]] == ["lib", "ml"] and records()[13]["environment"]["ML"] == "/coff"

        # Refusals run nothing and log nothing.
        count = len(records())
        unset = {k: v for k, v in environment.items() if k != "DIFFZILLA_RECORD_LOG"}
        refused = run("cl.exe", "/c a.c", code=9009, env=unset)
        assert "DIFFZILLA_RECORD_LOG" in refused.stderr and "FAKE-TOOL" not in refused.stdout
        run("cl.exe", "/c a.c", code=9009, env=dict(environment, DIFFZILLA_RECORD_REAL=str(standins)))
        run("cl.exe", "/c a.c", code=9009, env=dict(environment, DIFFZILLA_RECORD_REAL="relative"))
        run("rc.exe", "/r a.rc", code=9009)
        assert len(records()) == count

        # record-log turns the log into compile records and the ordered link line.
        cli = [str(args.cli.resolve()), "record-log", str(log)]
        database = root / "compile_commands.json"
        summary = json.loads(subprocess.run(cli + ["--compile-commands", str(database), "--format", "json"],
                                            capture_output=True, text=True, encoding="utf-8", check=True).stdout)
        assert summary["schema"] == "diffzilla.recorded-build" and summary["invocations"] == 14
        compiles = json.loads(database.read_text(encoding="utf-8"))
        assert compiles == summary["compile_commands"] and len(compiles) == 10
        assert compiles[-1]["file"] == "blit.asm" and compiles[-1]["output"] == "asm\\blit.obj"
        assert compiles[-1]["arguments"] == [str(real / "ml.exe"), "/coff", "/c", "/Foasm\\", "blit.asm"]
        assert summary["archives"][0]["inputs"] == ["second.obj", "first.obj"] and summary["archives"][0]["output"] == "video.lib"
        assert compiles[0]["file"] == "my file.c" and compiles[0]["output"] == "my file.obj"
        assert compiles[0]["arguments"] == [str(real / "cl.exe"), "/W3", "/nologo", "/O2", '/DNAME="x y"', "/c", "my file.c"]
        assert [s["reason"] for s in summary["skipped"]] == ["the tool failed", "response file absent.rsp was not captured"]
        assert summary["links"][0]["inputs"] == ["first.obj", "second.obj"] and summary["links"][0]["output"] == "game.exe"
        text = subprocess.run(cli, capture_output=True, text=True, encoding="utf-8", check=True).stdout
        assert text.startswith("Recorded build: 14 invocations, 10 compile records, 1 link lines, 1 archives, 2 skipped.")
        assert "Archive video.lib, members in order:\n  second.obj\n  first.obj\n" in text
        assert "  first.obj\n  second.obj\n" in text
        refused = subprocess.run(cli + ["--compile-commands", str(database)], capture_output=True, text=True)
        assert refused.returncode == 1 and json.loads(database.read_text(encoding="utf-8")) == compiles

        # --batch writes a script that replays the recorded invocations. This log
        # used an uncaptured response file, so it is refused and nothing is written.
        scripts = root / "scripts"
        scripts.mkdir()
        refused = subprocess.run(cli + ["--batch", str(scripts / "replay.cmd")], capture_output=True, text=True)
        assert refused.returncode == 1 and "absent.rsp" in refused.stderr and not any(scripts.iterdir())
        for name in ("re play.cmd", "replay.txt"):
            refused = subprocess.run(cli + ["--batch", str(scripts / name)], capture_output=True, text=True)
            assert refused.returncode != 0 and not any(scripts.iterdir()), name
        replay_log = root / "replay.jsonl"
        recording = dict(environment, DIFFZILLA_RECORD_LOG=str(replay_log))
        special = r'@options.rsp "/DNAME=\"x & y\"" /DP=50% /c'
        run("cl.exe", special, env=recording)
        run("cl.exe", "/c broken.c", code=5, env=dict(recording, DIFFZILLA_FAKE_EXIT="5"))
        run("link.exe", "@link.rsp /DEBUG", env=recording)
        (work / "options.rsp").unlink()
        (work / "link.rsp").unlink()
        made = subprocess.run([str(args.cli.resolve()), "record-log", str(replay_log), "--batch",
                               str(scripts / "replay.cmd")], capture_output=True, text=True, encoding="utf-8")
        assert made.returncode == 0 and "2 invocations, 1 failed ones left out, 2 response files" in made.stderr, made.stderr
        assert (scripts / "replay.1.1.rsp").read_bytes() == b'/O2 "my file.c"'
        assert (scripts / "replay.3.1.rsp").read_bytes() == b"/OUT:game.exe first.obj second.obj"
        assert "rem 2: cl failed when recorded; not replayed" in (scripts / "replay.cmd").read_text()
        # Run from elsewhere with a different CL: the recorded directory, CL and tail apply.
        clean = {k: v for k, v in environment.items() if not k.startswith("DIFFZILLA_RECORD_")}
        replayed = subprocess.run(["cmd", "/d", "/c", str(scripts / "replay.cmd")], cwd=root, env=dict(clean, CL="/WX"),
                                  capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
        assert replayed.returncode == 0, (replayed.stdout, replayed.stderr)
        # cmd separates a quoted program from its tail with two spaces; the tail
        # itself is the recorded one with response files pointing beside the script.
        lines = [line.replace('"  ', '" ', 1) for line in replayed.stdout.splitlines() if line.startswith("FAKE-")]
        options = scripts / "replay.1.1.rsp"
        assert lines == [f'FAKE-TOOL["{real / "cl.exe"}" @"{options}" "/DNAME=\\"x & y\\"" /DP=50% /c]', "FAKE-CL[/W3]",
                         f'FAKE-TOOL["{real / "link.exe"}" @"{scripts / "replay.3.1.rsp"}" /DEBUG]', "FAKE-CL[/W3]"], lines
        # The script stops at the first failure with its status.
        stopped = subprocess.run(["cmd", "/d", "/c", str(scripts / "replay.cmd")], env=dict(clean, DIFFZILLA_FAKE_EXIT="7"),
                                 capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
        assert stopped.returncode == 7 and stopped.stdout.count("FAKE-TOOL") == 1, (stopped.returncode, stopped.stdout)
        (work / "options.rsp").write_bytes(b"\xff\xfe" + '/O2 "my file.c"'.encode("utf-16-le"))
        (work / "link.rsp").write_bytes(b"/OUT:game.exe first.obj second.obj")

        # --makefile writes one rule per invocation, with the files each reads.
        made = subprocess.run(cli + ["--makefile", str(scripts / "build.mak")], capture_output=True, text=True)
        # The eight parallel compiles all build parallel.obj, so this log is refused.
        assert made.returncode == 1 and "both build" in made.stderr and not (scripts / "build.mak").exists()
        system = root / "system include"
        system.mkdir()
        (system / "sys.h").write_text("int sys;\n")
        (work / "a.c").write_text('#include "a.h"\n#include "missing.h"\nint a;\n')
        (work / "a.h").write_text("#include <sys.h>\n")
        make_log = root / "make.jsonl"
        making = dict(environment, DIFFZILLA_RECORD_LOG=str(make_log), INCLUDE=str(system))
        run("cl.exe", "/c /Foa.obj a.c", env=making)
        run("link.exe", "/OUT:game.exe a.obj LIBC.LIB", env=making)
        made = subprocess.run([str(args.cli.resolve()), "record-log", str(make_log), "--makefile",
                               str(scripts / "build.mak")], capture_output=True, text=True, encoding="utf-8")
        assert made.returncode == 0 and "2 rules, 0 failed invocations left out" in made.stderr, made.stderr
        makefile = (scripts / "build.mak").read_bytes().decode()
        quoted = lambda path: f'"{path}"'
        assert f'{quoted(work / "a.obj")}: \\\r\n\t{quoted(work / "a.c")} \\\r\n\t{quoted(work / "a.h")} \\\r\n\t' \
               f'{quoted(system / "sys.h")}\r\n\t@cmd /d /c {quoted(scripts / "build.1.cmd")}\r\n' in makefile, makefile
        assert f'{quoted(work / "game.exe")}: \\\r\n\t{quoted(work / "a.obj")}\r\n\t@cmd /d /c {quoted(scripts / "build.2.cmd")}' \
               in makefile and "missing.h" not in makefile and "LIBC" not in makefile, makefile
        assert (scripts / "build.1.cmd").read_bytes().decode().count("cl.exe") == 1
        twice = root / "twice.jsonl"
        twice.write_bytes(make_log.read_bytes().splitlines(keepends=True)[0] * 2)
        refused = subprocess.run([str(args.cli.resolve()), "record-log", str(twice), "--makefile", str(scripts / "twice.mak")],
                                 capture_output=True, text=True)
        assert refused.returncode == 1 and "both build" in refused.stderr and not (scripts / "twice.mak").exists()
        refused = subprocess.run([str(args.cli.resolve()), "record-log", str(make_log), "--makefile", str(scripts / "bad name.mak")],
                                 capture_output=True, text=True)
        assert refused.returncode != 0 and not (scripts / "bad name.mak").exists()
        nmake = shutil.which("nmake")
        if nmake:
            # NMAKE reruns only what a changed file affects.
            writing = dict(clean, DIFFZILLA_FAKE_WRITE="1")
            make = lambda: subprocess.run([nmake, "/nologo", "/f", str(scripts / "build.mak")], env=writing,
                                          capture_output=True, text=True, errors="replace", timeout=60)
            first = make()
            assert first.returncode == 0 and first.stdout.count("FAKE-TOOL") == 2, first.stdout
            assert make().stdout.count("FAKE-TOOL") == 0
            later = time.time() + 2
            os.utime(system / "sys.h", (later, later))
            again = make()
            assert again.returncode == 0 and again.stdout.count("FAKE-TOOL") == 2, again.stdout
            # Newer than everything the last run wrote, however long that run took.
            newest = max(later, *(path.stat().st_mtime for path in (work / "a.obj", work / "game.exe")))
            os.utime(work / "a.obj", (newest + 2, newest + 2))
            assert make().stdout.count("FAKE-TOOL") == 1
        else:
            print("record_standin: no nmake on PATH; the makefile was checked but not run")

        # --cmake writes the same rules as custom commands in a new directory.
        project = scripts / "cmake"
        made = subprocess.run([str(args.cli.resolve()), "record-log", str(make_log), "--cmake", str(project)],
                              capture_output=True, text=True, encoding="utf-8")
        assert made.returncode == 0 and "2 custom commands, 0 failed invocations left out" in made.stderr, made.stderr
        lists = (project / "CMakeLists.txt").read_bytes().decode()
        posix = lambda path: f'"{path.as_posix()}"'
        assert f'add_custom_command(OUTPUT {posix(work / "a.obj")}\r\n  DEPENDS\r\n    {posix(work / "a.c")}\r\n    ' \
               f'{posix(work / "a.h")}\r\n    {posix(system / "sys.h")}\r\n  COMMAND cmd /d /c ' \
               f'"{str(project / "replay.1.cmd").replace(chr(92), chr(92) * 2)}"\r\n  VERBATIM)' in lists, lists
        assert "add_custom_target(replay ALL DEPENDS" in lists and "missing.h" not in lists and "LIBC" not in lists, lists
        refused = subprocess.run([str(args.cli.resolve()), "record-log", str(make_log), "--cmake", str(project)],
                                 capture_output=True, text=True)
        assert refused.returncode == 1 and "new directory" in refused.stderr
        cmake = str(args.cmake)
        configured = subprocess.run([cmake, "-S", str(project), "-B", str(root / "cmake build"), "-G", args.cmake_generator],
                                    env=clean, capture_output=True, text=True, errors="replace", timeout=180)
        assert configured.returncode == 0, configured.stdout + configured.stderr
        writing = dict(clean, DIFFZILLA_FAKE_WRITE="1")

        def cmake_build():
            result = subprocess.run([cmake, "--build", str(root / "cmake build"), "--config", "Release"], env=writing,
                                    capture_output=True, text=True, errors="replace", timeout=180)
            assert result.returncode == 0, result.stdout + result.stderr
            return result.stdout.count("FAKE-TOOL")

        def touch(path):
            time.sleep(1.1)
            os.utime(path)

        # The makefile checks above may have left times in the future.
        for path in (work / "a.c", work / "a.h", system / "sys.h", work / "a.obj", work / "game.exe"):
            if path.exists():
                os.utime(path, (time.time() - 100, time.time() - 100))
        built = cmake_build()
        assert built in (0, 2), built
        assert cmake_build() == 0
        touch(system / "sys.h")
        assert cmake_build() == 2
        touch(work / "a.obj")
        assert cmake_build() == 1

        # record-build sets up the stand-ins for one build command and returns its status.
        shell = os.path.join(os.environ["SystemRoot"], "System32", "cmd.exe")
        built = root / "build.jsonl"
        recorder = [str(args.cli.resolve()), "record-build", shell, "--real-tools", str(real), "--directory", str(work),
                    "--arguments", f'/d /c "{work / "build.cmd"}"']
        # Shell syntax belongs in a batch file: each argument reaches the program on its own.
        (work / "build.cmd").write_bytes(b"@echo off\r\ncl /c one.c\r\nif errorlevel 1 exit /b %errorlevel%\r\n"
                                         b"link /OUT:one.exe one.obj\r\n")
        clean = {k: v for k, v in environment.items() if not k.startswith("DIFFZILLA_RECORD_")}

        def record_build(log_file, code, env=clean):
            result = subprocess.run(recorder + ["--log", str(log_file)], env=env, capture_output=True, text=True,
                                    encoding="utf-8", errors="replace", timeout=120)
            assert result.returncode == code, (result.returncode, result.stdout, result.stderr)
            return result

        result = record_build(built, 0)
        assert result.stdout.count("FAKE-TOOL") == 2 and "Recorded 2 tool invocations" in result.stdout
        tools = [json.loads(line)["tool"] for line in built.read_text(encoding="utf-8").splitlines()]
        assert tools == ["cl", "link"]
        failed = record_build(root / "failed.jsonl", 3, dict(clean, DIFFZILLA_FAKE_EXIT="3"))
        assert "the build exited with 3" in failed.stdout
        before = built.read_bytes()
        record_build(built, 1)
        assert built.read_bytes() == before
        relative = subprocess.run([str(args.cli.resolve()), "record-build", "cmd.exe", "--real-tools", str(real),
                                   "--log", str(root / "relative.jsonl")], capture_output=True, text=True)
        assert relative.returncode == 1 and not (root / "relative.jsonl").exists()
        missing = subprocess.run([str(args.cli.resolve()), "record-build", shell, "--real-tools", str(real)],
                                 capture_output=True, text=True)
        assert missing.returncode == 2


if __name__ == "__main__":
    main()
