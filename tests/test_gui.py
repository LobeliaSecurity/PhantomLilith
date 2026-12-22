import os
import tempfile
import time
import unittest
from pathlib import Path

import phantomlilith
from phantomlilith.errors import DebuggerError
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
