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

    def test_symbol_breakpoint_disable_and_stop(self):
        self.session = launch([sys.executable, "-c", CHILD_SLEEP], kill_on_exit=True)
        hits = []
        bp = self.session.breakpoints.software(
            "ntdll.dll!NtClose", lambda event: hits.append(event.address), name="NtClose"
        )
        self.assertEqual(bp.address, self.session.process.resolve("ntdll.dll!NtClose"))
        self.assertIs(self.session.breakpoints.find(name="NtClose"), bp)
        bp.disable()
        self.assertNotEqual(self.session.process.memory.read(bp.address, 1), b"\xCC")
        bp.enable()
        self.assertEqual(self.session.process.memory.read(bp.address, 1), b"\xCC")
        bp.action = "stop"
        self.session.run()
        self.assertGreaterEqual(bp.hit_count, 1)
        self.assertTrue(hits)
        self.assertFalse(self.session.running)

    def test_hardware_condition_and_log_action(self):
        self.session = launch([sys.executable, "-c", CHILD_SLEEP], kill_on_exit=True)
        hits = []
        target = self.session.process.resolve("ntdll.dll!NtClose")
        self.session.breakpoints.hardware(
            target,
            lambda event: hits.append(event.extra.get("fault_rip")),
            access="execute",
            condition=lambda event: event.context is not None and event.context.rip == target,
            action="log",
        )
        self.assertTrue(run_until(self.session, lambda: len(hits) >= 1, timeout=5))

    def test_run_to_and_watch_values(self):
        marker = Path(tempfile.gettempdir()) / f"phantomlilith_watch_{time.time_ns()}.txt"
        child = (
            "import ctypes, time, pathlib\n"
            f"p = pathlib.Path(r'{marker}')\n"
            "buf = ctypes.c_uint32(0)\n"
            "p.write_text(hex(ctypes.addressof(buf)))\n"
            "time.sleep(1.0)\n"
            "buf.value = 0xAABBCCDD\n"
            "time.sleep(6)\n"
        )
        self.session = launch([sys.executable, "-c", child], kill_on_exit=True)
        hits = []

        def waiter():
            deadline = time.time() + 4
            text = ""
            while time.time() < deadline:
                if marker.exists():
                    text = marker.read_text().strip()
                    if text:
                        break
                time.sleep(0.05)
            if not text:
                self.session._stop_requested = True
                return
            address = int(text, 16)
            self.session.breakpoints.hardware(
                address,
                lambda event: hits.append(
                    (event.extra.get("old_value"), event.extra.get("new_value"))
                ),
                access="write",
                size=4,
            )

        thread = threading.Thread(target=waiter, daemon=True)
        thread.start()
        run_until(self.session, lambda: bool(hits), timeout=6)
        thread.join(timeout=1)
        self.assertTrue(hits)
        self.assertEqual(hits[0][1], (0xAABBCCDD).to_bytes(4, "little"))
        marker.unlink(missing_ok=True)

        self.session.kill()
        self.session.detach()
        self.session = launch([sys.executable, "-c", CHILD_SLEEP], kill_on_exit=True)
        target = self.session.process.resolve("ntdll.dll!NtClose")
        self.session.run_to(target)
        self.session.run()
        self.assertIsNotNone(self.session.last_event)
        self.assertFalse(self.session.running)

    def test_deferred_breakpoint_for_missing_module(self):
        self.session = launch([sys.executable, "-c", CHILD_SLEEP], kill_on_exit=True)
        bp = self.session.breakpoints.defer("missing_module_zz.dll!Nope", name="deferred")
        self.assertTrue(bp.deferred)
        self.assertIs(self.session.breakpoints.find(name="deferred"), bp)

    def test_wow64_launch_when_available(self):
        candidates = [
            Path(r"C:\Windows\SysWOW64\notepad.exe"),
            Path(r"C:\Windows\SysWOW64\cmd.exe"),
        ]
        target = next((path for path in candidates if path.exists()), None)
        if target is None:
            self.skipTest("no WoW64 binary available")
        self.session = launch([str(target)], kill_on_exit=True)
        self.assertTrue(self.session.process.wow64)
        self.assertEqual(self.session.process.memory.read(self.session.process.image_base, 2), b"MZ")
        thread = next(iter(self.session.process.threads.values()))
        context = thread.get_context()
        self.assertGreater(context.rip, 0)
        self.assertGreater(context.rsp, 0)

    def test_stack_disassembly_and_dump(self):
        self.session = launch([sys.executable, "-c", CHILD_SLEEP], kill_on_exit=True)
        thread = next(iter(self.session.process.threads.values()))
        frames = thread.stack()
        self.assertGreaterEqual(len(frames), 1)
        self.assertTrue(frames[0].module)
        decoded = self.session.process.disassemble(self.session.process.resolve("ntdll.dll!NtClose"), 1)
        self.assertTrue(decoded[0].text)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "session.dmp"
            self.session.dump(path)
            self.assertTrue(path.exists())
            self.assertGreater(path.stat().st_size, 0)

    def test_follow_children_records_child(self):
        code = (
            "import subprocess, sys, time; "
            "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(3)']); "
            "time.sleep(3)"
        )
        self.session = launch([sys.executable, "-c", code], kill_on_exit=True, follow_children=True)
        run_until(self.session, lambda: len(self.session.children) >= 1, timeout=5)
        self.assertGreaterEqual(len(self.session.children), 1)


class AttachGuardTests(unittest.TestCase):
    def test_open_process_current(self):
        import os

        with open_process(os.getpid()) as process:
            self.assertEqual(process.memory.read(process.image_base, 2), b"MZ")


if __name__ == "__main__":
    unittest.main()
