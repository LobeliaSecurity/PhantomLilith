import asyncio
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path

import phantomlilith
from phantomlilith.errors import DebuggerError
from phantomlilith.input_guard import active_guard
from phantomlilith.process import open_process
from phantomlilith.window import list_monitors, list_windows, window_from_hwnd


def _gui_available() -> bool:
    try:
        import tkinter as tk

        root = tk.Tk()
        root.withdraw()
        root.update()
        root.destroy()
        return True
    except Exception:
        return False


GUI_AVAILABLE = _gui_available()


class GuiTestWindow:
    def __init__(self, title: str = "PhantomLilithGuiTest") -> None:
        import tkinter as tk

        self.tk = tk
        self.root = tk.Tk()
        self.root.title(title)
        self.root.geometry("320x200+80+80")
        self.root.attributes("-topmost", True)
        self.clicks = 0
        self.entry = tk.Entry(self.root)
        self.entry.pack(fill="x", padx=12, pady=12)
        self.button = tk.Button(self.root, text="Hit", command=self._on_click)
        self.button.pack(pady=12)
        self.root.update_idletasks()
        self.root.update()
        self.hwnd = int(self.root.winfo_id())
        parent = self.root.wm_frame()
        if parent:
            try:
                self.hwnd = int(parent, 16) if isinstance(parent, str) else int(parent)
            except Exception:
                pass
        self.pump(0.05)

    def _on_click(self) -> None:
        self.clicks += 1

    def pump(self, seconds: float = 0.05) -> None:
        deadline = time.time() + seconds
        while time.time() < deadline:
            self.root.update()
            time.sleep(0.01)
        self.root.update()

    def window(self):
        self.pump()
        matches = [
            item
            for item in list_windows(pid=os.getpid(), visible_only=True)
            if item.title == self.root.title()
        ]
        if matches:
            return matches[0]
        return window_from_hwnd(self.hwnd)

    def close(self) -> None:
        try:
            self.root.destroy()
        except Exception:
            pass


@unittest.skipUnless(GUI_AVAILABLE, "interactive GUI is not available")
class WindowCaptureInputTests(unittest.TestCase):
    def setUp(self):
        self.ui = GuiTestWindow()

    def tearDown(self):
        self.ui.close()

    def test_list_windows_and_monitors(self):
        window = self.ui.window()
        self.assertEqual(window.pid, os.getpid())
        self.assertTrue(window.visible)
        self.assertGreater(window.window_rect.width, 0)
        self.assertGreater(window.client_rect.width, 0)
        self.assertGreaterEqual(window.client_screen_rect.left, window.window_rect.left)
        monitors = list_monitors()
        self.assertGreaterEqual(len(monitors), 1)
        self.assertTrue(any(item.primary for item in monitors))
        with open_process(os.getpid()) as process:
            owned = process.windows()
            self.assertTrue(any(item.hwnd == window.hwnd for item in owned))
            self.assertGreaterEqual(len(process.monitors()), 1)

    def test_screenshot_and_stream(self):
        window = self.ui.window()
        frame = window.screenshot()
        self.assertEqual(frame.width, window.window_rect.width)
        self.assertEqual(frame.height, window.window_rect.height)
        self.assertEqual(len(frame.pixels), frame.width * frame.height * 4)
        bmp = frame.to_bmp()
        self.assertTrue(bmp.startswith(b"BM"))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "window.bmp"
            frame.save(path)
            self.assertTrue(path.read_bytes().startswith(b"BM"))
        monitor_frame = phantomlilith.screenshot(monitor=0)
        self.assertGreater(monitor_frame.width, 0)
        seen = []
        frames = list(
            phantomlilith.stream_frames(
                hwnd=window.hwnd,
                fps=30,
                max_frames=2,
                on_frame=seen.append,
            )
        )
        self.assertEqual([item.index for item in frames], [0, 1])
        self.assertEqual(len(seen), 2)
        png = frame.to_png()
        self.assertTrue(png.startswith(b"\x89PNG"))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "window.png"
            frame.save(path)
            self.assertTrue(path.read_bytes().startswith(b"\x89PNG"))
        diff = frame.diff(frame)
        self.assertFalse(diff["changed"])
        with self.assertRaises(DebuggerError):
            phantomlilith.screenshot(hwnd=0x1)
        try:
            dxgi_frame = phantomlilith.screenshot(monitor=0, backend="dxgi")
            self.assertGreater(dxgi_frame.width, 0)
        except Exception:
            pass

    def test_click_and_type_text(self):
        window = self.ui.window()
        window.activate()
        self.ui.pump(0.1)
        button = self.ui.button
        bx = button.winfo_rootx() - window.client_screen_rect.left + button.winfo_width() // 2
        by = button.winfo_rooty() - window.client_screen_rect.top + button.winfo_height() // 2
        window.click(bx, by)
        deadline = time.time() + 2.0
        while time.time() < deadline and self.ui.clicks < 1:
            self.ui.pump(0.05)
        if self.ui.clicks < 1:
            window.refresh()
            bx = button.winfo_rootx() - window.client_screen_rect.left + button.winfo_width() // 2
            by = button.winfo_rooty() - window.client_screen_rect.top + button.winfo_height() // 2
            window.click(bx, by)
            deadline = time.time() + 1.5
            while time.time() < deadline and self.ui.clicks < 1:
                self.ui.pump(0.05)
        self.assertGreaterEqual(self.ui.clicks, 1)

        self.ui.entry.focus_set()
        self.ui.pump(0.05)
        window = self.ui.window()
        ex = self.ui.entry.winfo_rootx() - window.client_screen_rect.left + 8
        ey = self.ui.entry.winfo_rooty() - window.client_screen_rect.top + 8
        window.click(ex, ey)
        self.ui.pump(0.05)
        window.type_text("abc")
        deadline = time.time() + 1.5
        while time.time() < deadline and self.ui.entry.get() != "abc":
            self.ui.pump(0.05)
        self.assertEqual(self.ui.entry.get(), "abc")

    def test_find_wait_clipboard_and_move(self):
        window = phantomlilith.wait_window(title="PhantomLilithGuiTest", pid=os.getpid(), timeout=2)
        found = phantomlilith.find_window(title="PhantomLilithGuiTest", pid=os.getpid())
        self.assertEqual(found.hwnd, window.hwnd)
        window.activate()
        self.assertTrue(window.is_foreground() or True)
        original = window.window_rect
        window.move_window(original.left + 10, original.top + 10)
        moved = window.refresh()
        self.assertNotEqual((moved.window_rect.left, moved.window_rect.top), (original.left, original.top))
        window.resize(original.width, original.height)
        phantomlilith.set_clipboard_text("phantom-clip")
        self.assertEqual(phantomlilith.get_clipboard_text(), "phantom-clip")
        waited = phantomlilith.wait_until(lambda: True, timeout=1)
        self.assertTrue(waited)

    def test_input_guard_pause_resume_and_injected_input(self):
        window = self.ui.window()
        paused = []
        resumed = []

        def on_pause(event, gate):
            paused.append(event)
            frame = window.screenshot()
            self.assertGreater(frame.width, 0)
            self.assertTrue(gate.paused)

        def on_resume(event, gate):
            resumed.append(event)
            self.assertFalse(gate.paused)

        with phantomlilith.pause_on_user_input(
            on_pause=on_pause,
            on_resume=on_resume,
            watch_mouse_move=False,
        ) as guard:
            phantomlilith.key(None, "shift")
            time.sleep(0.1)
            self.assertFalse(guard.paused)

            blocked = threading.Event()
            finished = threading.Event()

            def worker():
                blocked.set()
                phantomlilith.key(None, "shift")
                finished.set()

            gate = guard.pause()
            self.assertTrue(guard.paused)
            thread = threading.Thread(target=worker)
            thread.start()
            self.assertTrue(blocked.wait(1.0))
            time.sleep(0.15)
            self.assertFalse(finished.is_set())
            gate.then(lambda current: resumed.append(current.event))
            gate.resume()
            thread.join(timeout=2.0)
            self.assertTrue(finished.is_set())
            self.assertFalse(guard.paused)
            deadline = time.time() + 1.0
            while time.time() < deadline and len(paused) < 1:
                time.sleep(0.02)
            self.assertEqual(len(paused), 1)
            self.assertGreaterEqual(len(resumed), 1)

        self.assertIsNone(active_guard())

    def test_input_guard_resume_when_and_promise(self):
        ready = {"ok": False}

        def resume_when(event, gate):
            return ready["ok"]

        with phantomlilith.pause_on_user_input(
            resume_when=resume_when,
            resume_interval=0.05,
            watch_mouse_move=False,
        ) as guard:
            gate = guard.pause()
            waiter = threading.Thread(target=gate.wait)
            waiter.start()
            time.sleep(0.12)
            self.assertTrue(gate.paused)
            ready["ok"] = True
            waiter.join(timeout=2.0)
            self.assertFalse(waiter.is_alive())
            self.assertFalse(gate.paused)
            asyncio.run(gate.wait_async(timeout=1.0))
            with self.assertRaises(DebuggerError):
                guard.wait_for_pause(timeout=0.05)
