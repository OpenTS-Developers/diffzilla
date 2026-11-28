"""Explicit local HTTP host and stdio-bridge entry points."""

import argparse
import asyncio
import json
import logging
import os
import sys
from pathlib import Path

from . import connect as connect_module
from .backend import BackendConfig
from .bridge import bridge
from .server import HostConfig, serve


def parser():
    result = argparse.ArgumentParser(prog="diffzilla-mcp", description="Local authenticated adapter. It does not install or register itself.")
    commands = result.add_subparsers(dest="command", required=True)
    host = commands.add_parser("serve", help="Run one shared diffzilla-service over local HTTP")
    host.add_argument("--backend", type=Path, required=True, help="Absolute path to the diffzilla-service executable")
    for root in ("project", "image", "output", "object", "import"):
        host.add_argument(f"--{root}-root", action="append", type=Path, default=[], help="Allowed folder, absolute (repeatable)")
    host.add_argument("--host", default="127.0.0.1", choices=("127.0.0.1", "localhost", "::1"), help="Local HTTP address")
    host.add_argument("--port", type=int, default=8765, help="Local HTTP port (default 8765)")
    host.add_argument("--token-env", default="DIFFZILLA_MCP_TOKEN", help="Environment variable with the HTTP token")
    host.add_argument("--request-timeout", type=float, default=60.0, help="HTTP request deadline in seconds (default 60)")
    host.add_argument("--shutdown-grace", type=float, default=30.0, help="Shutdown grace period in seconds (default 30)")
    host.add_argument("--concurrency", type=int, default=32, help="Concurrent HTTP request limit (default 32)")
    host.add_argument("--workers", type=int, default=4, help="Worker count, 1..16 (default 4)")
    host.add_argument("--job-workers", type=int, default=2, help="Job worker count (default 2)")
    host.add_argument("--job-queue", type=int, default=32, help="Queued job limit (default 32)")
    host.add_argument("--job-retained", type=int, default=128, help="Stored job limit (default 128)")
    host.add_argument("--job-result-rows", type=int, default=65536, help="Result row limit per job (default 65536)")
    host.add_argument("--job-result-bytes", type=int, default=16 * 1024 * 1024, help="Result byte limit per job (default 16777216)")
    stdio = commands.add_parser("bridge", help="Connect MCP over stdio to a running host")
    stdio.add_argument("--url", required=True, help="Local URL of the running host")
    stdio.add_argument("--token-env", default="DIFFZILLA_MCP_TOKEN", help="Environment variable with the host token")
    stdio.add_argument("--mode", default="auto", choices=("auto", "legacy", "2026-07-28"))
    connect = commands.add_parser("connect", help="Start the shared host from the per-user config if needed, then bridge stdio to it")
    connect.add_argument("--config", type=Path, help="Host config; default: the per-user diffzilla folder's mcp-host.json")
    connect.add_argument("--mode", default="auto", choices=("auto", "legacy", "2026-07-28"))
    connect.add_argument("--start-only", action="store_true", help="Start or find the host, print its URL as JSON, exit")
    init = commands.add_parser("init", help="Write a starting per-user host config and token file")
    init.add_argument("--config", type=Path, help="Where to write it; default: the per-user diffzilla folder's mcp-host.json")
    init.add_argument("--backend", type=Path, required=True, help="Absolute path to the diffzilla-service executable")
    init.add_argument("--port", type=int, default=8765, help="Local HTTP port for the new config")
    for root in ("project", "image", "output", "object", "import"):
        init.add_argument(f"--{root}-root", action="append", default=[], help="Allowed folder, absolute (repeatable)")
    return result


def main(argv=None):
    options = parser().parse_args(argv)
    logging.basicConfig(level=logging.WARNING, stream=sys.stderr)
    logging.getLogger("diffzilla_mcp").setLevel(logging.INFO)
    try:
        if options.command == "serve":
            backend = BackendConfig(options.backend, tuple(options.project_root), tuple(options.image_root),
                                    tuple(options.output_root), options.request_timeout, options.concurrency,
                                    options.workers, (options.token_env,), options.shutdown_grace,
                                    object_roots=tuple(options.object_root),
                                    job_workers=options.job_workers, job_queue=options.job_queue,
                                    job_retained=options.job_retained, job_result_rows=options.job_result_rows,
                                    job_result_bytes=options.job_result_bytes,
                                    import_roots=tuple(options.import_root))
            asyncio.run(serve(HostConfig(backend, options.host, options.port, options.token_env)))
        elif options.command == "bridge":
            asyncio.run(bridge(options.url, options.token_env, options.mode))
        elif options.command == "init":
            path = options.config or connect_module.default_config_path()
            roots = {kind: getattr(options, f"{kind}_root") for kind in connect_module.ROOT_KINDS}
            connect_module.init_config(path, options.backend, roots, options.port)
            print(f"Wrote {path} and a new token file beside it; add the folders the host may use under \"roots\".",
                  file=sys.stderr)
        else:
            config = connect_module.load_config(options.config or connect_module.default_config_path())
            started, token = connect_module.ensure_host(config)
            url = f"http://127.0.0.1:{config['port']}/mcp"
            if options.start_only:
                print(json.dumps({"listening": True, "started": started, "url": url}))
                return 0
            os.environ[connect_module.TOKEN_ENV] = token
            asyncio.run(bridge(url, connect_module.TOKEN_ENV, options.mode))
    except KeyboardInterrupt:
        pass
    except Exception as error:
        print(f"diffzilla-mcp: {type(error).__name__}: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
