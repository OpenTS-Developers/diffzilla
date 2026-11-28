"""Optional finite synthetic regression over official MCP HTTP transport.

Owns exactly one test host and fresh native states. No dependency installation,
model calls, external assets, resource kits, snapshot copying or PE execution.
"""

import argparse
import importlib.metadata
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOKEN_ENV = "DIFFZILLA_SYNTHETIC_WORKFLOW_TOKEN"
TOKEN = "synthetic-test-only-bearer-" + "0123456789abcdef" * 3


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def run(command, environment=None, timeout=120):
    return subprocess.run([str(arg) for arg in command], env=environment, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout)


def baseline_checks():
    # -S removes site packages: even MCP-free baseline help must be useful.
    help_result = run([sys.executable, "-S", ROOT / "tests/support/mcp_client.py", "--help"])
    require(help_result.returncode == 0 and "--workspace" in help_result.stdout, "MCP-free client --help failed")
    skipped = run([sys.executable, "-S", ROOT / "tests/support/mcp_client.py", "--url", "http://127.0.0.1:8765/mcp",
                   "--workspace", ".", "--out", "."])
    require(skipped.returncode == 77 and "skipped" in skipped.stderr.lower(), "Missing SDK was not a distinct optional skip")


class PrivateHost:
    """Own exactly the process this test creates; never attach/kill a user host."""
    def __init__(self, backend, workspace, temporary):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]
        self.url = f"http://127.0.0.1:{self.port}/mcp"
        self.log_path = temporary / "host.log"
        self.log = self.log_path.open("wb")
        self.environment = dict(os.environ)
        self.environment[TOKEN_ENV] = TOKEN
        self.environment["PYTHONPATH"] = str(ROOT / "mcp")
        self.process = subprocess.Popen([sys.executable, "-m", "diffzilla_mcp", "serve", "--backend", str(backend),
            "--project-root", str(workspace), "--image-root", str(workspace / "image"),
            "--import-root", str(workspace / "analysis"), "--output-root", str(workspace / "output"),
            "--object-root", str(workspace / "comparison"), "--port", str(self.port), "--token-env", TOKEN_ENV],
            env=self.environment, stdin=subprocess.PIPE, stdout=self.log, stderr=self.log,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0)

    def __enter__(self):
        try:
            deadline = time.monotonic() + 45
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            while time.monotonic() < deadline:
                require(self.process.poll() is None, "Private MCP host exited before readiness")
                try:
                    with opener.open(f"http://127.0.0.1:{self.port}/.well-known/oauth-protected-resource/mcp", timeout=1) as response:
                        if response.status == 200:
                            return self
                except (urllib.error.URLError, TimeoutError):
                    pass
                time.sleep(0.05)
            raise AssertionError("Private MCP host did not become ready")
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.process.poll() is None:
            self.process.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGTERM)
            try:
                self.process.wait(timeout=40)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=10)
        if self.process.stdin is not None:
            self.process.stdin.close()
        self.log.close()
        require(TOKEN.encode() not in self.log_path.read_bytes(), "Private host logged token")

    def __exit__(self, *_):
        self.close()


def workflow(options):
    if options.work_dir is not None:
        options.work_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="diffzilla-synthetic-mcp-", dir=options.work_dir) as name:
        temporary = Path(name).resolve()
        workspace = temporary / "work"
        sys.path.insert(0, str(ROOT / "tools"))
        from support.native_setup import prepare_workspace, prepare_discovery
        from support.native_model import assert_export_proof
        runner = prepare_workspace(options.cli.resolve(), workspace, "Ready")
        prepare_discovery(runner)
        require(all((workspace / path).is_file() for path in
                    ("project/project.toml", "discovery-project/project.toml", "image/workshop.exe")),
                "Synthetic setup did not create independent Ready/Modules states")
        require((workspace / "output").is_dir(), "Generated workspace lacks existing output parent")
        output = workspace / "output/synthetic-client"
        require(not output.exists(), "Private workspace contains a previous client output")
        before = {path.relative_to(workspace).as_posix(): path.read_bytes() for path in
                  (workspace / "image/workshop.exe", workspace / "comparison/synthetic.obj")}
        with PrivateHost(options.backend.resolve(), workspace, temporary) as host:
            command = [sys.executable, ROOT / "tests/support/mcp_client.py", "--url", host.url,
                       "--token-env", TOKEN_ENV, "--workspace", workspace, "--out", output]
            completed = run(command, host.environment, timeout=180)
            if completed.returncode != 0:
                failure = json.loads((output / "report.json").read_text(encoding="utf-8")) if (output / "report.json").is_file() else {}
                raise AssertionError("Regression client failed: " + json.dumps(failure.get("error", {}))
                                     + completed.stdout[-500:] + completed.stderr[-500:])
            report_text = (output / "report.json").read_text(encoding="utf-8")
            report = json.loads(report_text)
            require(report["status"] == "passed" and report["model_calls"] == 0, "Client reported success incorrectly")
            expected = {"stale_generation_preserves_draft", "disjoint_merge", "immutable_pinned_view", "conflict_preserves_losing_draft", "saved_snapshot_jobs",
                        "discovery_did_not_mutate", "promotion_code_relocations", "reviewed_switch_published",
                        }
            require(expected <= report["checks"].keys() and all(report["checks"][key] == "passed" for key in expected),
                    "Regression client omitted a required regression assertion")
            require(all(row["status"] == "closed" for row in report["cleanup"]), "Client leaked owned handles")
            require(TOKEN not in report_text and str(temporary) not in report_text and temporary.as_posix() not in report_text,
                    "Client report leaked token or private absolute path")
            require(TOKEN not in completed.stdout and TOKEN not in completed.stderr, "Client console leaked token")
            methods = [row["method"] for row in report["calls"]]
            require(methods.count("operation.status") == 1 and methods.count("draft.commit") == 5,
                    "Ignored reply was retried or conflict publication omitted")
            require("job.apply_scan" not in methods and "project.create" not in methods and "operation.reconcile" not in methods,
                    "Client silently mutated scan/host state or replayed a known publication")
            require(host.process.poll() is None, "Client stopped the existing host")
            # Rerun is rejected BEFORE connecting or editing: same destination is
            # never overwritten, and ready symbol mutations are not replayed.
            digest_before = (output / "report.json").read_bytes()
            repeated = run(command, host.environment)
            require(repeated.returncode == 1 and (output / "report.json").read_bytes() == digest_before,
                    "Client rerun overwrote output or passed incorrectly")
            outside = run([*command[:-1], temporary / "outside"], host.environment)
            require(outside.returncode == 1 and not (temporary / "outside").exists(), "Client wrote outside WORK/output")
        require(all((workspace / path).read_bytes() == data for path, data in before.items()), "Client changed generated source inputs")
        # Native CLI is used only to check metadata; it never executes workshop.exe.
        for project in (workspace / "project", workspace / "discovery-project"):
            checked = run([options.cli.resolve(), "check", project, "--image", workspace / "image/workshop.exe"])
            require(checked.returncode == 0, "CLI disagrees with published MCP project metadata")
        from verify_export import verify
        for project, package, module in ((workspace / "project", output / "ready-export", "Workshop"),
                                         (workspace / "project", output / "ready-export", "Storage"),
                                         (workspace / "discovery-project", output / "switch-export", "Workshop")):
            verified, _ = verify(project, package, workspace / "image/workshop.exe", module)
            assert_export_proof(verified, "Switch" if project.name == "discovery-project" else module)
        print("Synthetic MCP workflow passed: optional help/skip, actual SDK transport, sealed reviews, jobs, COFF/package proof, privacy, non-overwrite and cleanup.")


def main(argv=None):
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--backend", type=Path, required=True)
    result.add_argument("--cli", type=Path, required=True)
    result.add_argument("--work-dir", type=Path, required=True, help="Parent for a unique owned private directory")
    options = result.parse_args(argv)
    baseline_checks()
    try:
        if importlib.metadata.version("mcp") != "2.2.0":
            print("Optional MCP workflow skipped: run with supplied mcp==2.2.0 interpreter.")
            return 77
    except importlib.metadata.PackageNotFoundError:
        print("Optional MCP workflow skipped: SDK is not installed; nothing installed automatically.")
        return 77
    workflow(options)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
