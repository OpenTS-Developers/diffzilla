import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cli", type=Path, required=True)
    args = parser.parse_args()
    cli = str(args.cli.resolve())
    with tempfile.TemporaryDirectory(prefix="diffzilla-capture-cli-") as temporary:
        script = Path(temporary) / "setup.bat"
        script.write_bytes(b"@echo off\r\necho Synthetic setup %1\r\nset DIFFZILLA_CLI_CAPTURE=%1\r\nset DIFFZILLA_CLI_GONE=\r\n")
        environment = dict(os.environ, DIFFZILLA_CLI_GONE="present")

        def run(extra, code=0):
            result = subprocess.run([cli, "toolchain-env", str(script)] + extra, capture_output=True, text=True,
                                    encoding="utf-8", env=environment, timeout=120)
            assert result.returncode == code, (result.returncode, result.stdout, result.stderr)
            return result

        captured = json.loads(run(["--capture", "--arguments", "x86", "--format", "json"]).stdout)
        assert captured["schema"] == "diffzilla.toolchain-environment-capture" and captured["schema_version"] == 1
        assert captured["arguments"] == "x86" and captured["exit_code"] == 0
        assert "Synthetic setup x86" in captured["script_output"]
        assert captured["variables"] == [{"name": "DIFFZILLA_CLI_CAPTURE", "value": "x86"},
                                         {"name": "DIFFZILLA_CLI_GONE", "value": None}], captured["variables"]
        text = run(["--capture", "--arguments", "x86"]).stdout
        assert "the script ran once through cmd and exited with 0" in text
        assert "  DIFFZILLA_CLI_CAPTURE=x86\n" in text and "  DIFFZILLA_CLI_GONE removed\n" in text
        run(["--capture", "--profile", "msvc6"], 2)
        run(["--capture", "--format", "xml"], 2)
        run(["--capture", "--arguments", "x86 & echo injected"], 1)
        run(["--arguments", "x86"], 2)

        # These paths reach both the CLI stem conversion and recorded-build path formatting.
        root = Path(temporary) / "replay-非"
        root.mkdir()
        log = root / "recorded.jsonl"
        record = {"schema": "diffzilla.tool-invocation", "version": 1, "tool": "cl",
                  "real": "C:\\synthetic\\cl.exe", "directory": str(root), "command_line": "/c native-非.cpp",
                  "arguments": ["/c", "native-非.cpp"], "response_files": [], "environment": {}, "exit_code": 0}
        log.write_text(json.dumps(record, ensure_ascii=False) + "\n", encoding="utf-8")
        batch = root / "build-非.cmd"
        replay = subprocess.run([cli, "record-log", str(log), "--batch", str(batch), "--format", "json"],
                                capture_output=True, text=True, encoding="utf-8", timeout=120)
        assert replay.returncode == 1 and "Use only letters, digits" in replay.stderr and not batch.exists(), (replay.returncode, replay.stdout, replay.stderr)
        # The existing script-name restriction still applies; the directory and source paths accept UTF-8.
        batch = root / "build.cmd"
        replay = subprocess.run([cli, "record-log", str(log), "--batch", str(batch), "--format", "json"],
                                capture_output=True, text=True, encoding="utf-8", timeout=120)
        assert replay.returncode == 0 and batch.is_file(), (replay.returncode, replay.stdout, replay.stderr)
        assert "native-非" in json.loads(replay.stdout)["compile_commands"][0]["file"]


if __name__ == "__main__":
    main()
