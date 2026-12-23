import asyncio
import ctypes
import secrets
import sys
import unittest

from phantomlilith.api import kernel32
from phantomlilith.remote.config import AgentPolicy, ExecLimits
from phantomlilith.remote.exec_worker import ExecBackend
from phantomlilith.remote.protocol import RemoteError
from phantomlilith.remote.worker import WorkerLink, WorkerServer
from phantomlilith.structs.process import JOBOBJECT_EXTENDED_LIMIT_INFORMATION

SYNCHRONIZE = 0x00100000
SPAWN_CHILD = (
    "import subprocess, sys, time;"
    "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)']);"
    "print(p.pid, flush=True);"
)


def make_agent(name="a", **limits):
    return AgentPolicy(name, "ab" * 32, "lab1", frozenset({"exec"}), ExecLimits(**limits))


class ExecTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.backend = ExecBackend()
        self.agent = make_agent()
        self.addAsyncCleanup(self.backend.close_session, "s")

    async def call(self, method, params=None, blob=b"", *, session="s", agent=None, backend=None):
        return await (backend or self.backend).call(
            session, agent or self.agent, method, params or {}, blob
        )

    async def start(self, code, **kwargs):
        result, _ = await self.call("exec.start", {"argv": [sys.executable, "-c", code]}, **kwargs)
        return result["job"]

    async def child_handle(self, job, **kwargs):
        for _ in range(500):
            _, data = await self.call("exec.output", {"job": job}, **kwargs)
            if data.endswith(b"\n"):
                handle = kernel32.open_process(SYNCHRONIZE, False, int(data))
                self.addCleanup(kernel32.close_handle, handle)
                return handle
            await asyncio.sleep(0.02)
        self.fail("child did not start")

    def assert_exited(self, handle):
        self.assertEqual(kernel32.kernel32.WaitForSingleObject(handle, 5000), 0)

    async def assert_error(self, code, awaitable):
        with self.assertRaises(RemoteError) as caught:
            await awaitable
        self.assertEqual(caught.exception.code, code)

    def test_job_structure_size(self):
        self.assertEqual(ctypes.sizeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION), 144)

    async def test_input_output_and_exit_code(self):
        job = await self.start(
            "import sys; d = sys.stdin.read(); print(d.upper(), end='');"
            "print('err', end='', file=sys.stderr); sys.exit(3)"
        )
        await self.call("exec.stdin", {"job": job, "eof": True}, b"hello")
        status, _ = await self.call("exec.wait", {"job": job})
        self.assertEqual((status["status"], status["exit_code"]), ("exited", 3))
        result, data = await self.call("exec.output", {"job": job})
        self.assertEqual((data, result["eof"]), (b"HELLO", True))
        _, data = await self.call("exec.output", {"job": job, "stream": "stderr"})
        self.assertEqual(data, b"err")

    async def test_closing_a_session_kills_descendants(self):
        job = await self.start(SPAWN_CHILD + "time.sleep(120)")
        handle = await self.child_handle(job)
        await self.backend.close_session("s")
        self.assert_exited(handle)
        await self.assert_error("closed", self.start("pass"))

    async def test_descendants_do_not_outlive_the_command(self):
        job = await self.start(SPAWN_CHILD + "time.sleep(1)")
        handle = await self.child_handle(job)
        status, _ = await self.call("exec.wait", {"job": job})
        self.assertEqual(status["status"], "exited")
        self.assert_exited(handle)

    async def test_cancel_and_timeout(self):
        job = await self.start("import time; time.sleep(120)")
        status, _ = await self.call("exec.cancel", {"job": job})
        self.assertEqual(status["status"], "cancelled")
        job = await self.start("import time; time.sleep(120)", agent=make_agent(timeout_seconds=1))
        status, _ = await self.call("exec.wait", {"job": job})
        self.assertEqual(status["status"], "timeout")

    async def test_output_and_memory_limits(self):
        job = await self.start("print('x' * 100000)", agent=make_agent(output_bytes=1000))
        status, _ = await self.call("exec.wait", {"job": job})
        _, data = await self.call("exec.output", {"job": job})
        self.assertEqual((len(data), status["truncated"], status["exit_code"]), (1000, True, 0))
        job = await self.start("bytearray(300 * 1024 * 1024)", agent=make_agent(memory_mb=100))
        status, _ = await self.call("exec.wait", {"job": job})
        self.assertNotEqual(status["exit_code"], 0)

    async def test_job_limit_and_session_isolation(self):
        agent = make_agent(max_jobs=1)
        job = await self.start("import time; time.sleep(120)", agent=agent)
        await self.assert_error("busy", self.start("pass", agent=agent))
        await self.assert_error("not_found", self.call("exec.cancel", {"job": job}, session="t"))

    async def test_invalid_arguments(self):
        for argv in (None, [], "cmd", [""], ["a", 1], ["a\0b"]):
            with self.subTest(argv=argv):
                await self.assert_error("invalid", self.call("exec.start", {"argv": argv}))

    async def test_worker_link_loss_kills_jobs(self):
        token = secrets.token_bytes(32)
        server = WorkerServer(self.backend, token)
        await server.start(0)
        self.addAsyncCleanup(server.stop)
        link = WorkerLink(server.port, token)
        self.addAsyncCleanup(link.close)
        job = await self.start(SPAWN_CHILD + "time.sleep(120)", backend=link, session="linked")
        handle = await self.child_handle(job, backend=link, session="linked")
        await link.close()
        await asyncio.to_thread(self.assert_exited, handle)

    async def test_worker_rejects_a_wrong_token(self):
        server = WorkerServer(self.backend, secrets.token_bytes(32))
        await server.start(0)
        self.addAsyncCleanup(server.stop)
        link = WorkerLink(server.port, secrets.token_bytes(32))
        await self.assert_error("unavailable", self.start("pass", backend=link))


if __name__ == "__main__":
    unittest.main()
