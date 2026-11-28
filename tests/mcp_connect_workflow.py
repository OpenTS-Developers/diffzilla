"""diffzilla-mcp connect and init: the per-user config folder, config checks, and one shared host per port.

Owns the one host it starts (found through the pid file connect writes) and stops it at the end.
"""

import argparse
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "mcp"))
from diffzilla_mcp import connect  # noqa: E402

checks = 0


def need(condition, message):
    global checks
    checks += 1
    if not condition:
        raise AssertionError(message)


def refused(call, text):
    try:
        call()
    except RuntimeError as error:
        need(text in str(error), f"refusal names {text!r}: {error}")
        return
    need(False, f"expected a refusal naming {text!r}")


def folder_rules():
    win = connect.user_config_root(environ={"APPDATA": r"C:\Users\u\AppData\Roaming"}, platform="win32", home="/h")
    need(win == Path(r"C:\Users\u\AppData\Roaming"), f"Windows uses APPDATA: {win}")
    refused(lambda: connect.user_config_root(environ={}, platform="win32", home="/h"), "APPDATA")
    need(connect.user_config_root(environ={}, platform="darwin", home="/h") == Path("/h/Library/Application Support"),
         "macOS uses Application Support")
    need(connect.user_config_root(environ={}, platform="linux", home="/h") == Path("/h/.config"), "Linux default ~/.config")
    need(connect.user_config_root(environ={"XDG_CONFIG_HOME": "/x"}, platform="linux", home="/h") == Path("/x"),
         "Linux honours XDG_CONFIG_HOME")
    need(connect.user_config_root(environ={"XDG_CONFIG_HOME": "rel"}, platform="linux", home="/h") == Path("/h/.config"),
         "a relative XDG_CONFIG_HOME is ignored, as the XDG rules say")
    need(connect.default_config_path(environ={}, platform="linux", home="/h") == Path("/h/.config/diffzilla/mcp-host.json"),
         "the config is <root>/diffzilla/mcp-host.json")


def config_checks(temp, backend):
    path = temp / "checks" / "mcp-host.json"
    refused(lambda: connect.load_config(path), "diffzilla-mcp init")
    path.parent.mkdir(parents=True)
    good = {"backend": str(backend), "token_file": str(temp / "t"), "port": 8765}
    for change, text in (({"port": 0}, "port"), ({"port": "8765"}, "port"), ({"backend": "relative.exe"}, "absolute"),
                         ({"extra": 1}, "unknown keys extra"), ({"roots": {"project": "x"}}, "roots"),
                         ({"roots": {"elsewhere": []}}, "roots")):
        path.write_text(json.dumps({**good, **change}), encoding="utf-8")
        refused(lambda: connect.load_config(path), text)
    path.write_text(json.dumps({"backend": str(backend), "port": 1}), encoding="utf-8")
    refused(lambda: connect.load_config(path), "missing token_file")
    path.write_text("{", encoding="utf-8")
    refused(lambda: connect.load_config(path), "not valid JSON")
    path.write_text(json.dumps(good), encoding="utf-8")
    loaded = connect.load_config(path)
    need(loaded["log_dir"] == path.parent / "logs" and loaded["working_directory"] == path.parent,
         "logs and working folder default to the config's folder")
    (temp / "short").write_text("abc\n", encoding="utf-8")
    refused(lambda: connect.read_token(temp / "short"), "at least 32")


def init_checks(temp, backend):
    path = temp / "init" / "mcp-host.json"
    refused(lambda: connect.init_config(path, temp / "missing.exe", {}), "No backend program")
    refused(lambda: connect.init_config(path, "relative.exe", {}), "absolute")
    config = connect.init_config(path, backend, {"project": [str(temp)]}, port=9999)
    need(path.is_file() and config["roots"]["project"] == [str(temp)], "init writes the config with its roots")
    token = connect.read_token(config["token_file"])
    need(len(token) >= 32, "init writes a usable token")
    refused(lambda: connect.init_config(path, backend, {}), "already exists")
    need(connect.read_token(config["token_file"]) == token, "a refused init leaves the token alone")


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def live_checks(temp, backend):
    workspace = temp / "workspace"
    workspace.mkdir()
    path = temp / "live" / "mcp-host.json"
    port = free_port()
    connect.init_config(path, backend, {"project": [str(workspace)]}, port=port)
    environment = dict(os.environ, PYTHONPATH=str(ROOT / "mcp"))
    command = [sys.executable, "-m", "diffzilla_mcp", "connect", "--config", str(path), "--start-only"]

    def start():
        return subprocess.run(command, env=environment, capture_output=True, text=True, timeout=120)

    pid_file = path.parent / "logs" / "host.pid"
    try:
        # Three clients at once: the lock lets exactly one start the host.
        with ThreadPoolExecutor(3) as pool:
            results = list(pool.map(lambda _: start(), range(3)))
        for result in results:
            need(result.returncode == 0, f"connect --start-only failed: {result.stderr[-800:]}")
        reports = [json.loads(result.stdout) for result in results]
        need(all(r["listening"] and r["url"] == f"http://127.0.0.1:{port}/mcp" for r in reports), f"each client finds the host: {reports}")
        need(sum(r["started"] for r in reports) == 1, f"exactly one client starts the host: {reports}")
        need(pid_file.is_file(), "the starting client records the host's pid in the log folder")
        again = start()
        need(again.returncode == 0 and json.loads(again.stdout)["started"] is False, "a later client reuses the running host")
    finally:
        if pid_file.is_file():
            pid = int(pid_file.read_text(encoding="ascii"))
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline and connect.listening(port):
                time.sleep(0.2)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--backend", type=Path, required=True)
    options = parser.parse_args()
    backend = options.backend.resolve()
    folder_rules()
    with tempfile.TemporaryDirectory(prefix="diffzilla-connect-", ignore_cleanup_errors=True) as name:
        temp = Path(name)
        config_checks(temp, backend)
        init_checks(temp, backend)
        live_checks(temp, backend)
    print(f"mcp connect workflow: {checks} checks passed")


if __name__ == "__main__":
    main()
