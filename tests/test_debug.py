import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from phantomlilith import launch
from phantomlilith.defines import MemoryProtection
from phantomlilith.errors import DebuggerError
from phantomlilith.process import open_process


CHILD_SLEEP = "import time; time.sleep(8)"


def run_until(session, predicate, timeout=5.0):
    deadline = time.time() + timeout

    def watchdog():
        while time.time() < deadline and not predicate():
            time.sleep(0.05)
        session._stop_requested = True

    thread = threading.Thread(target=watchdog, daemon=True)
    thread.start()
    session.run()
    thread.join(timeout=1)
    return predicate()


class DebugSessionTests(unittest.TestCase):
    def tearDown(self):
        session = getattr(self, "session", None)
        if session is not None:
            try:
                if session.attached:
                    session.kill()
            except Exception:
                pass
            try:
                session.detach()
            except Exception:
                pass
            try:
                session.process.close()
            except Exception:
                pass

    def test_launch_modules_and_detach(self):
        self.session = launch([sys.executable, "-c", CHILD_SLEEP], kill_on_exit=True)
        self.assertTrue(self.session.attached)
        self.assertIn("ntdll.dll", self.session.process.modules)
        self.assertGreater(self.session.process.resolve("ntdll.dll!NtClose"), 0)
        self.session.detach()
        self.assertFalse(self.session.attached)

    def test_software_breakpoint_and_single_step_restore(self):
        self.session = launch([sys.executable, "-c", CHILD_SLEEP], kill_on_exit=True)
        target = self.session.process.resolve("ntdll.dll!NtClose")
        hits = []

        def on_hit(event):
            hits.append(event.context.rip)

        self.session.breakpoints.software(target, on_hit, name="NtClose")
        self.assertEqual(self.session.process.memory.read(target, 1), b"\xCC")
        self.assertTrue(run_until(self.session, lambda: len(hits) >= 2, timeout=5))
        self.assertGreaterEqual(len(hits), 2)
        self.assertTrue(all(rip == target for rip in hits[:2]))

    def test_hardware_breakpoint(self):
        self.session = launch([sys.executable, "-c", CHILD_SLEEP], kill_on_exit=True)
        target = self.session.process.resolve("ntdll.dll!NtClose")
        hits = []
        self.session.breakpoints.hardware(target, lambda event: hits.append(event.address), access="execute")
        self.assertTrue(run_until(self.session, lambda: len(hits) >= 1, timeout=5))
        self.assertEqual(hits[0], target)

    def test_memory_breakpoint_guard_and_write(self):
        marker = Path(tempfile.gettempdir()) / f"phantomlilith_bp_{time.time_ns()}.txt"
        child = (
            "import ctypes, time, pathlib\n"
            f"p = pathlib.Path(r'{marker}')\n"
            "buf = ctypes.c_uint32(0)\n"
            "p.write_text(hex(ctypes.addressof(buf)))\n"
            "time.sleep(0.5)\n"
            "buf.value = 0xA1B2C3D4\n"
            "time.sleep(6)\n"
        )
        self.session = launch([sys.executable, "-c", child], kill_on_exit=True)
        hits = []

        def waiter():
            deadline = time.time() + 4
            while time.time() < deadline and not marker.exists():
                time.sleep(0.05)
            if not marker.exists():
                self.session._stop_requested = True
                return
            address = int(marker.read_text(), 16)
            self.session.breakpoints.memory(
                address, lambda event: hits.append(event.address), size=4, access="write"
            )
            region = self.session.process.memory.query(address)
            hits.append(("guard", bool(region.protect & MemoryProtection.PAGE_GUARD)))

        thread = threading.Thread(target=waiter, daemon=True)
        thread.start()
        run_until(self.session, lambda: any(isinstance(item, int) for item in hits), timeout=6)
        thread.join(timeout=1)
        self.assertTrue(marker.exists())
        self.assertIn(("guard", True), hits)
        self.assertTrue(any(isinstance(item, int) for item in hits))
        marker.unlink(missing_ok=True)

    def test_step_into(self):
        self.session = launch([sys.executable, "-c", CHILD_SLEEP], kill_on_exit=True)
        steps = []
        self.session.on("single_step", lambda event: steps.append(event.extra.get("reason")))
        self.session.step_into()
        self.assertTrue(run_until(self.session, lambda: "step_into" in steps, timeout=5))

    def test_wow64_rejected_when_available(self):
        candidates = [
            Path(r"C:\Windows\SysWOW64\notepad.exe"),
            Path(r"C:\Windows\SysWOW64\cmd.exe"),
        ]
        target = next((path for path in candidates if path.exists()), None)
        if target is None:
            self.skipTest("no WoW64 binary available")
        with self.assertRaises(DebuggerError):
            self.session = launch([str(target)], kill_on_exit=True)


class AttachGuardTests(unittest.TestCase):
    def test_open_process_current(self):
        import os

        with open_process(os.getpid()) as process:
            self.assertEqual(process.memory.read(process.image_base, 2), b"MZ")


if __name__ == "__main__":
    unittest.main()
