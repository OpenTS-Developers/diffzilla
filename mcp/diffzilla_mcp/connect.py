"""`connect` and `init`: one shared local host per user, found through one per-user config file.

Every repository's MCP entry can then be the same: run `diffzilla-mcp connect`. It starts the host if nothing is
listening on the configured port, then bridges this client's stdio to it. The config holds what is particular to the
machine (backend, token file, port, allowed roots), so it stays private and outside every repository.
"""

import contextlib
import json
import os
import secrets
import socket
import subprocess
import sys
import time
from pathlib import Path, PurePosixPath

TOKEN_ENV = "DIFFZILLA_MCP_TOKEN"
CONFIG_NAME = "mcp-host.json"
ROOT_KINDS = ("project", "image", "output", "object", "import")
KEYS = {"backend", "token_file", "port", "log_dir", "working_directory", "roots"}


def user_config_root(environ=None, platform=None, home=None):
    """The folder diffzilla's per-user folder lives in; the GUI resolves the same one (`src/gui/main.cpp`)."""
    environ = os.environ if environ is None else environ
    platform = sys.platform if platform is None else platform
    home = Path.home() if home is None else Path(home)
    if platform == "win32":
        if not environ.get("APPDATA"):
            raise RuntimeError("APPDATA is not set")
        return Path(environ["APPDATA"])
    if platform == "darwin":
        return home / "Library" / "Application Support"
    xdg = environ.get("XDG_CONFIG_HOME")
    return Path(xdg) if xdg and PurePosixPath(xdg).is_absolute() else home / ".config"


def config_dir(**kwargs):
    return user_config_root(**kwargs) / "diffzilla"


def default_config_path(**kwargs):
    return config_dir(**kwargs) / CONFIG_NAME


def _absolute(value, what):
    path = Path(value)
    if not path.is_absolute():
        raise RuntimeError(f"{what} must be an absolute path: {value}")
    return path


def load_config(path):
    path = Path(path)
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise RuntimeError(f"No host config at {path}; create one with: diffzilla-mcp init --backend PATH") from None
    except json.JSONDecodeError as error:
        raise RuntimeError(f"{path} is not valid JSON: {error}") from None
    if not isinstance(config, dict):
        raise RuntimeError(f"{path} must contain a JSON object")
    unknown = sorted(set(config) - KEYS)
    if unknown:
        raise RuntimeError(f"{path}: unknown keys {', '.join(unknown)}")
    for key in ("backend", "token_file", "port"):
        if key not in config:
            raise RuntimeError(f"{path}: missing {key}")
    port = config["port"]
    if type(port) is not int or not 1 <= port <= 65535:
        raise RuntimeError(f"{path}: port must be 1..65535")
    roots = config.get("roots", {})
    if not isinstance(roots, dict) or set(roots) - set(ROOT_KINDS) or \
            any(not isinstance(v, list) or not all(isinstance(x, str) for x in v) for v in roots.values()):
        raise RuntimeError(f"{path}: roots maps {', '.join(ROOT_KINDS)} to lists of absolute folders")
    result = {
        "backend": _absolute(config["backend"], "backend"),
        "token_file": _absolute(config["token_file"], "token_file"),
        "port": port,
        "log_dir": _absolute(config["log_dir"], "log_dir") if config.get("log_dir") else path.parent / "logs",
        "working_directory": _absolute(config["working_directory"], "working_directory")
        if config.get("working_directory") else path.parent,
        "roots": {kind: [_absolute(r, f"{kind} root") for r in roots.get(kind, [])] for kind in ROOT_KINDS},
        "path": path,
    }
    return result


def read_token(path):
    token = Path(path).read_text(encoding="utf-8").strip()
    if len(token) < 32 or any(c.isspace() for c in token):
        raise RuntimeError("The token file must contain one token of at least 32 characters")
    return token


def listening(port, host="127.0.0.1"):
    try:
        with socket.create_connection((host, port), timeout=0.4):
            return True
    except OSError:
        return False


@contextlib.contextmanager
def startup_lock(path, timeout=30.0):
    """One process at a time decides whether to start the host; a lock file works on every platform."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a+b") as handle:
        deadline = time.monotonic() + timeout
        while True:
            try:
                if os.name == "nt":
                    import msvcrt
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise RuntimeError("Timed out waiting for another client to start the host") from None
                time.sleep(0.1)
        try:
            yield
        finally:
            if os.name == "nt":
                import msvcrt
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def serve_command(config):
    command = [sys.executable, "-m", "diffzilla_mcp", "serve", "--backend", str(config["backend"]),
               "--host", "127.0.0.1", "--port", str(config["port"]), "--token-env", TOKEN_ENV]
    for kind in ROOT_KINDS:
        for root in config["roots"][kind]:
            command += [f"--{kind}-root", str(root)]
    return command


def ensure_host(config, startup_timeout=25.0):
    """Start the host unless something already listens on the port; returns True when this call started it."""
    token = read_token(config["token_file"])
    if listening(config["port"]):
        return False, token
    with startup_lock(config["path"].parent / "host.lock"):
        if listening(config["port"]):
            return False, token
        log_dir = config["log_dir"]
        log_dir.mkdir(parents=True, exist_ok=True)
        env = dict(os.environ, **{TOKEN_ENV: token})
        detached = {"creationflags": subprocess.CREATE_NO_WINDOW | subprocess.DETACHED_PROCESS
                    | subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt" else {"start_new_session": True}
        with open(log_dir / "host.stdout.log", "ab") as stdout, open(log_dir / "host.stderr.log", "ab") as stderr:
            process = subprocess.Popen(serve_command(config), cwd=config["working_directory"], env=env,
                                       stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr, **detached)
        # Nothing but the bridge's own protocol may reach stdout; status goes to the log folder.
        deadline = time.monotonic() + startup_timeout
        while not listening(config["port"]):
            if process.poll() is not None:
                raise RuntimeError(f"The host exited; see {log_dir / 'host.stderr.log'}")
            if time.monotonic() >= deadline:
                raise RuntimeError(f"The host did not start in {startup_timeout:.0f} s; see {log_dir}")
            time.sleep(0.1)
        (log_dir / "host.pid").write_text(f"{process.pid}\n", encoding="ascii")
        return True, token


def init_config(path, backend, roots, port=8765, force_token=False):
    """Write a starting config and a new token file beside it. The command does not overwrite an existing config."""
    path = Path(path)
    if path.exists():
        raise RuntimeError(f"{path} already exists; edit it instead")
    backend = _absolute(backend, "backend")
    if not backend.is_file():
        raise RuntimeError(f"No backend program at {backend}")
    config = {"backend": str(backend), "token_file": str(path.parent / "token.private"), "port": port,
              "roots": {kind: [str(_absolute(r, f"{kind} root")) for r in roots.get(kind, [])] for kind in ROOT_KINDS}}
    path.parent.mkdir(parents=True, exist_ok=True)
    token_file = Path(config["token_file"])
    if not token_file.exists() or force_token:
        token_file.write_text(secrets.token_urlsafe(48) + "\n", encoding="utf-8")
        if os.name != "nt":
            token_file.chmod(0o600)
    path.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    return config
