"""One bounded asynchronous JSON-RPC pipe to the trusted native subprocess."""

import asyncio
import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .schemas import METHODS, MUTATING, REQUEST_BYTES, RESPONSE_BYTES


class BackendError(RuntimeError):
    def __init__(self, code, message, *, request_id=None, dispatched=False, uncertain=False):
        super().__init__(message)
        self.code = code
        self.request_id = request_id
        self.dispatched = dispatched
        self.uncertain = uncertain

    def payload(self):
        value = {"category": "transport", "code": self.code, "message": str(self),
                 "uncertain": self.uncertain, "data": {"dispatched": self.dispatched}}
        if self.request_id is not None:
            value["request_id"] = self.request_id
        return value


class NativeError(RuntimeError):
    def __init__(self, error, *, method=None):
        super().__init__(error["message"])
        self.error = error
        data = error.get("data", {})
        self.uncertain = method in MUTATING and data.get("category") == "protocol" and data.get("code") in (
            "response_limit", "internal_error")

    def payload(self):
        data = self.error.get("data", {})
        return {"category": data.get("category", "native"), "code": data.get("code", str(self.error["code"])),
                "message": self.error["message"], "data": data, "uncertain": self.uncertain}


@dataclass(frozen=True)
class BackendConfig:
    executable: Path
    project_roots: tuple[Path, ...]
    image_roots: tuple[Path, ...]
    output_roots: tuple[Path, ...]
    timeout: float = 60.0
    concurrency: int = 32
    workers: int = 4
    remove_environment: tuple[str, ...] = ()
    shutdown_grace: float = 30.0
    object_roots: tuple[Path, ...] = ()
    job_workers: int = 2
    job_queue: int = 32
    job_retained: int = 128
    job_result_rows: int = 65536
    job_result_bytes: int = 16 * 1024 * 1024
    import_roots: tuple[Path, ...] = ()

    def command(self):
        if not self.executable.is_absolute() or not self.executable.is_file():
            raise ValueError("Backend must be an absolute path to an existing trusted executable")
        if (not 1 <= self.concurrency <= 32 or not 1 <= self.workers <= 16 or not 0 < self.timeout <= 3600
                or not 0 < self.shutdown_grace <= 120):
            raise ValueError("Backend concurrency, worker count or timeout is out of range")
        command = [str(self.executable)]
        for flag, roots in (("--project-root", self.project_roots), ("--image-root", self.image_roots),
                            ("--output-root", self.output_roots), ("--object-root", self.object_roots),
                            ("--import-root", self.import_roots)):
            for root in roots:
                if not root.is_absolute() or not root.is_dir():
                    raise ValueError("Configured roots must be absolute existing directories")
                command.extend((flag, str(root)))
        for flag, value, maximum in (("--job-workers", self.job_workers, 16), ("--job-queue", self.job_queue, 1024),
                                     ("--job-retained", self.job_retained, 4096),
                                     ("--job-result-rows", self.job_result_rows, 65536),
                                     ("--job-result-bytes", self.job_result_bytes, 16 * 1024 * 1024)):
            minimum = 1024 if flag == "--job-result-bytes" else 1
            if not isinstance(value, int) or isinstance(value, bool) or not minimum <= value <= maximum:
                raise ValueError("Job limit is outside its allowed range")
            command.extend((flag, str(value)))
        return [*command, "--workers", str(self.workers), "--response-bytes", str(RESPONSE_BYTES)]


@dataclass
class Pending:
    future: asyncio.Future
    method: str
    dispatched: bool = False


class ChildJob:
    def __init__(self, pid):
        self.handle = None
        if os.name == "nt":
            import win32api
            import win32con
            import win32job

            job = win32job.CreateJobObject(None, "")
            try:
                limits = win32job.QueryInformationJobObject(job, win32job.JobObjectExtendedLimitInformation)
                limits["BasicLimitInformation"]["LimitFlags"] |= win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                win32job.SetInformationJobObject(job, win32job.JobObjectExtendedLimitInformation, limits)
                process = win32api.OpenProcess(win32con.PROCESS_SET_QUOTA | win32con.PROCESS_TERMINATE, False, pid)
                try:
                    win32job.AssignProcessToJobObject(job, process)
                finally:
                    process.Close()
            except BaseException:
                job.Close()
                raise
            self.handle = job

    def close(self):
        if self.handle is not None:
            self.handle.Close()
            self.handle = None


def _strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate backend response key")
        result[key] = value
    return result


def _consume(future):
    if not future.cancelled():
        future.exception()


class Backend:
    def __init__(self, config):
        self.config = config
        self.process = None
        self.job = None
        self.pending: dict[str, Pending] = {}
        self.stderr = bytearray()
        self.capabilities: dict[str, Any] = {}
        self._slots = asyncio.Semaphore(config.concurrency)
        self._waiting = 0
        self._write_lock = asyncio.Lock()
        self._sequence = 0
        self._fatal = None
        self._closing = False
        self._close_task = None
        self._tasks = []

    @property
    def pid(self):
        return self.process.pid if self.process else None

    async def start(self):
        if self.process is not None:
            raise RuntimeError("Backend cannot be started twice")
        environment = dict(os.environ)
        for name in self.config.remove_environment:
            environment.pop(name.upper() if os.name == "nt" else name, None)
        self.process = await asyncio.create_subprocess_exec(
            *self.config.command(), stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE, env=environment, limit=RESPONSE_BYTES + 2,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
        try:
            self.job = ChildJob(self.process.pid)
            self._tasks = [asyncio.create_task(self._read_stdout()), asyncio.create_task(self._read_stderr())]
            capabilities = await self.call("service.capabilities", {})
            if not isinstance(capabilities, dict) or not METHODS.issubset(set(capabilities.get("methods", []))):
                raise BackendError("incompatible_backend", "The backend is missing required methods")
            self.capabilities = capabilities
        except BaseException:
            await self.close()
            raise
        return self

    def _failure(self, identity, pending, code, message):
        return BackendError(code, message, request_id=identity, dispatched=pending.dispatched,
                            uncertain=pending.dispatched and pending.method in MUTATING)

    def _fail_all(self, code, message):
        self._fatal = (code, message)
        for identity, pending in list(self.pending.items()):
            if not pending.future.done():
                pending.future.set_exception(self._failure(identity, pending, code, message))
            self._slots.release()
        self.pending.clear()

    async def _read_stdout(self):
        try:
            while True:
                line = await self.process.stdout.readline()
                if not line:
                    if self._closing:
                        return
                    raise ValueError("The backend closed stdout")
                if len(line) > RESPONSE_BYTES + 1 or not line.endswith(b"\n"):
                    raise ValueError("The backend exceeded the response size limit")
                response = json.loads(line.decode("utf-8"), object_pairs_hook=_strict_object,
                                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError("The backend sent a nonfinite JSON number")))
                if not isinstance(response, dict) or response.get("jsonrpc") != "2.0" or not isinstance(response.get("id"), str):
                    raise ValueError("Invalid backend response envelope")
                if set(response) not in ({"jsonrpc", "id", "result"}, {"jsonrpc", "id", "error"}):
                    raise ValueError("Invalid backend response fields")
                if "error" in response:
                    error = response["error"]
                    if (not isinstance(error, dict) or not isinstance(error.get("code"), int)
                            or isinstance(error.get("code"), bool) or not isinstance(error.get("message"), str)
                            or ("data" in error and not isinstance(error["data"], dict))):
                        raise ValueError("Invalid backend error response")
                elif not isinstance(response["result"], dict):
                    raise ValueError("Invalid backend result object")
                identity = response["id"]
                pending = self.pending.pop(identity, None)
                if pending is None:
                    if self._closing:
                        continue
                    raise ValueError("Unexpected backend response identity")
                self._slots.release()
                if "error" in response:
                    pending.future.set_exception(NativeError(response["error"], method=pending.method))
                else:
                    pending.future.set_result(response["result"])
        except asyncio.CancelledError:
            raise
        except Exception:
            self._fail_all("backend_failed", "The connection to the backend failed. Dispatched writes may have run.")

    async def _read_stderr(self):
        while data := await self.process.stderr.read(4096):
            self.stderr.extend(data)
            if len(self.stderr) > 64 * 1024:
                del self.stderr[:-64 * 1024]

    async def _send(self, identity, pending, line):
        async with self._write_lock:
            if self._fatal or self._closing:
                code, message = self._fatal or ("backend_closed", "The backend is closing")
                raise self._failure(identity, pending, code, message)
            pending.dispatched = True
            self.process.stdin.write(line)
            await self.process.stdin.drain()

    async def call(self, method, params, *, timeout=None):
        if method not in METHODS:
            raise BackendError("invalid_method", "Method is outside the backend's fixed catalog")
        if self.process is None or self._closing or self._fatal:
            code, message = self._fatal or ("backend_closed", "The backend is not available")
            raise BackendError(code, message)
        bulk = method in ("diff.name_proposals", "draft.apply_names", "names.plan", "draft.apply_names_list",
                          "module.plan_from_objects", "draft.create_modules", "draft.move_symbol_owner")
        budget = (210.0 if bulk else self.config.timeout) if timeout is None else timeout
        if not 0 < budget <= 3600:
            raise ValueError("Request timeout is out of range")
        deadline = asyncio.get_running_loop().time() + budget
        if self._waiting >= self.config.concurrency:
            raise BackendError("backend_busy", "The backend request queue is full")
        self._waiting += 1
        try:
            await asyncio.wait_for(self._slots.acquire(), budget)
        except asyncio.TimeoutError:
            raise BackendError("backend_busy", "The request expired while waiting for a queue slot") from None
        finally:
            self._waiting -= 1
        self._sequence += 1
        identity = f"python-{self._sequence}"
        pending = Pending(asyncio.get_running_loop().create_future(), method)
        self.pending[identity] = pending
        pending.future.add_done_callback(_consume)
        try:
            line = (json.dumps({"jsonrpc": "2.0", "id": identity, "method": method, "params": params},
                               ensure_ascii=False, allow_nan=False, separators=(",", ":")) + "\n").encode("utf-8")
            if len(line) > REQUEST_BYTES + 1:
                raise BackendError("request_limit", "The request to the backend exceeds 1 MiB", request_id=identity)
            await asyncio.wait_for(self._send(identity, pending, line), max(0, deadline - asyncio.get_running_loop().time()))
            return await asyncio.wait_for(asyncio.shield(pending.future), max(0, deadline - asyncio.get_running_loop().time()))
        except asyncio.TimeoutError:
            raise self._failure(identity, pending, "timeout", "The backend reply timed out. Do not assume rollback or retry automatically.") from None
        except (BrokenPipeError, ConnectionError, OSError):
            self._fail_all("backend_failed", "The connection failed while sending input to the backend. Dispatched writes may have run.")
            raise self._failure(identity, pending, "backend_failed", "The connection failed while sending input to the backend") from None
        finally:
            # A dispatched request retains its slot until its reply or transport failure.
            if not pending.dispatched and self.pending.pop(identity, None) is not None:
                self._slots.release()
                pending.future.cancel()

    async def close(self):
        if self._close_task is None:
            self._closing = True
            self._close_task = asyncio.create_task(self._close())
        await asyncio.shield(self._close_task)

    async def _close(self):
        self._fail_all("backend_closed", "The host closed. Dispatched writes may have run.")
        try:
            if self.process is not None:
                if self.process.stdin is not None:
                    self.process.stdin.close()
                try:
                    await asyncio.wait_for(self.process.wait(), self.config.shutdown_grace)
                except asyncio.TimeoutError:
                    try:
                        self.process.kill()
                    except ProcessLookupError:
                        pass
                    await self.process.wait()
        finally:
            for task in self._tasks:
                task.cancel()
            if self._tasks:
                await asyncio.gather(*self._tasks, return_exceptions=True)
            if self.job is not None:
                self.job.close()
                self.job = None
