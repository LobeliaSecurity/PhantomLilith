"""Background commands, each contained in its own Job Object.

The job ends when its first process exits: remaining descendants are killed.
"""

from __future__ import annotations

import asyncio
import subprocess
import threading
import time
import uuid
from pathlib import Path

from phantomlilith.api import kernel32
from phantomlilith.errors import Win32Error, check_bool
from phantomlilith.remote.config import AgentPolicy, ExecLimits
from phantomlilith.remote.protocol import RemoteError

PROCESS_LIMIT = 64
FINISHED_JOBS = 16
MAX_WAIT_SECONDS = 60
READ_CHUNK = 1024 * 1024
_CREATE_SUSPENDED = 0x00000004
_THREAD_SUSPEND_RESUME = 0x0002


class _Job:
    def __init__(self, session: str, agent: str, argv: list[str], cwd, limits: ExecLimits) -> None:
        self.id = uuid.uuid4().hex
        self.session = session
        self.agent = agent
        self.status = "running"
        self.exit_code: int | None = None
        self.truncated = False
        self.done = asyncio.Event()
        self.writing = False
        self._loop = asyncio.get_running_loop()
        self._output = {"stdout": bytearray(), "stderr": bytearray()}
        self._remaining = limits.output_bytes
        self._lock = threading.Lock()
        self._stdin_lock = threading.Lock()
        self._reason: str | None = None
        self._handle = kernel32.create_limited_job(limits.memory_mb * 1024 * 1024, PROCESS_LIMIT)
        self.process: subprocess.Popen | None = None
        try:
            self.process = subprocess.Popen(
                argv,
                cwd=cwd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
                creationflags=_CREATE_SUSPENDED | subprocess.CREATE_NO_WINDOW,
            )
            # Nothing has run yet, so no child can escape before the assignment.
            check_bool(
                kernel32.kernel32.AssignProcessToJobObject(
                    self._handle, int(self.process._handle)
                ),
                "AssignProcessToJobObject",
            )
            self._resume()
        except BaseException:
            if self.process is not None:
                self.process.kill()
                self.process.wait()
                for pipe in (self.process.stdin, self.process.stdout, self.process.stderr):
                    pipe.close()
            kernel32.close_handle(self._handle)
            raise
        self._readers = [
            threading.Thread(target=self._read, args=(name,), daemon=True) for name in self._output
        ]
        for thread in self._readers:
            thread.start()
        threading.Thread(target=self._watch, args=(limits.timeout_seconds,), daemon=True).start()

    def _resume(self) -> None:
        for tid in kernel32.enum_process_threads(self.process.pid):
            thread = kernel32.open_thread(_THREAD_SUSPEND_RESUME, False, tid)
            try:
                if kernel32.kernel32.ResumeThread(thread) == 0xFFFFFFFF:
                    raise Win32Error.from_last_error("ResumeThread")
            finally:
                kernel32.close_handle(thread)

    def _read(self, name: str) -> None:
        pipe = getattr(self.process, name)
        try:
            while chunk := pipe.read(65536):
                with self._lock:
                    kept = chunk[: self._remaining]
                    self._output[name] += kept
                    self._remaining -= len(kept)
                    # Keep draining so the command does not block on a full pipe.
                    self.truncated |= len(kept) < len(chunk)
        except (OSError, ValueError):
            pass

    def _watch(self, timeout: int) -> None:
        try:
            self.process.wait(timeout)
        except subprocess.TimeoutExpired:
            self.terminate("timeout")
            self.process.wait()
        with self._lock:
            kernel32.kernel32.TerminateJobObject(self._handle, 1)
            kernel32.close_handle(self._handle)
            self._handle = 0
        for thread in self._readers:
            thread.join(5)
        for pipe in (self.process.stdout, self.process.stderr):
            pipe.close()
        # A blocked write has failed by now because every reader is dead.
        with self._stdin_lock:
            self.process.stdin.close()
        self.exit_code = self.process.returncode
        self.status = self._reason or "exited"
        try:
            self._loop.call_soon_threadsafe(self.done.set)
        except RuntimeError:
            pass  # The event loop has already shut down.

    def terminate(self, reason: str) -> None:
        with self._lock:
            if self._handle:
                self._reason = self._reason or reason
                kernel32.kernel32.TerminateJobObject(self._handle, 1)

    def output(self, name: str, offset: int) -> tuple[dict, bytes]:
        with self._lock:
            data = bytes(self._output[name][offset : offset + READ_CHUNK])
            size = len(self._output[name])
        following = offset + len(data)
        return {
            "next": following,
            "eof": self.done.is_set() and following >= size,
            "truncated": self.truncated,
        }, data

    def write(self, data: bytes, eof: bool) -> None:
        with self._stdin_lock:
            view = memoryview(data)
            while view:
                view = view[self.process.stdin.write(view) :]
            if eof:
                self.process.stdin.close()

    def describe(self) -> dict:
        finished = self.done.is_set()
        return {
            "job": self.id,
            "status": self.status if finished else "running",
            "exit_code": self.exit_code if finished else None,
            "truncated": self.truncated,
        }


class ExecBackend:
    def __init__(self, root: str | Path | None = None) -> None:
        """Commands start in ``root/<agent>`` unless they pass their own ``cwd``."""
        self._root = Path(root) if root is not None else None
        self._jobs: dict[str, _Job] = {}
        self._closed: set[str] = set()

    async def call(
        self, session: str, agent: AgentPolicy, method: str, params: dict, blob: bytes
    ) -> tuple[object, bytes]:
        if session in self._closed:
            raise RemoteError("closed", "the session is closed")
        if method == "exec.start":
            return self._start(session, agent, params), b""
        job = self._jobs.get(params.get("job")) if isinstance(params.get("job"), str) else None
        if job is None or job.session != session:
            raise RemoteError("not_found", "the job does not exist")
        if method == "exec.output":
            name, offset = params.get("stream", "stdout"), params.get("offset", 0)
            if name not in ("stdout", "stderr") or type(offset) is not int or offset < 0:
                raise RemoteError("invalid", "invalid stream or offset")
            return job.output(name, offset)
        if method == "exec.stdin":
            return await self._stdin(job, blob, params.get("eof", False)), b""
        if method == "exec.cancel":
            job.terminate("cancelled")
            await asyncio.wait_for(job.done.wait(), 15)
            return job.describe(), b""
        if method == "exec.wait":
            timeout = params.get("timeout", MAX_WAIT_SECONDS)
            if type(timeout) not in (int, float) or not 0 <= timeout <= MAX_WAIT_SECONDS:
                raise RemoteError("invalid", f"timeout must be from 0 to {MAX_WAIT_SECONDS}")
            try:
                await asyncio.wait_for(job.done.wait(), timeout)
            except asyncio.TimeoutError:
                pass
            return job.describe(), b""
        raise RemoteError("unavailable", "unknown exec method")

    def _start(self, session: str, agent: AgentPolicy, params: dict) -> dict:
        argv, cwd = params.get("argv"), params.get("cwd")
        if (
            not isinstance(argv, list)
            or not argv
            or not all(isinstance(item, str) and "\0" not in item for item in argv)
            or not argv[0]
        ):
            raise RemoteError("invalid", "argv must be a non-empty list of strings")
        if cwd is not None and (not isinstance(cwd, str) or "\0" in cwd):
            raise RemoteError("invalid", "cwd must be a string")
        running = [
            job for job in self._jobs.values() if job.agent == agent.name and not job.done.is_set()
        ]
        if len(running) >= agent.exec_limits.max_jobs:
            raise RemoteError("busy", "the job limit has been reached")
        try:
            if cwd is None and self._root is not None:
                folder = self._root / agent.name
                folder.mkdir(parents=True, exist_ok=True)
                cwd = str(folder)
            job = _Job(session, agent.name, argv, cwd, agent.exec_limits)
        except (OSError, Win32Error) as exc:
            raise RemoteError("start_failed", str(exc)) from None
        self._jobs[job.id] = job
        finished = [
            item for item in self._jobs.values() if item.session == session and item.done.is_set()
        ]
        for item in finished[:-FINISHED_JOBS]:
            del self._jobs[item.id]
        return job.describe()

    async def _stdin(self, job: _Job, data: bytes, eof: object) -> dict:
        if type(eof) is not bool:
            raise RemoteError("invalid", "eof must be true or false")
        if job.writing:
            raise RemoteError("busy", "another write is in progress")
        job.writing = True

        def write() -> None:
            try:
                job.write(data, eof)
            finally:
                job.writing = False

        try:
            await asyncio.to_thread(write)
        except (OSError, ValueError):
            raise RemoteError("closed", "stdin is closed") from None
        return {}

    async def close_session(self, session: str) -> None:
        self._closed.add(session)
        jobs = [job for job in self._jobs.values() if job.session == session]
        for job in jobs:
            job.terminate("cancelled")
        deadline = time.monotonic() + 15
        for job in jobs:
            await asyncio.wait_for(job.done.wait(), max(0.01, deadline - time.monotonic()))
            del self._jobs[job.id]
