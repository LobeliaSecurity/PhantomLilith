from __future__ import annotations

import ctypes
import time

from phantomlilith.api import kernel32, user32
from phantomlilith.defines import ClipboardFormats, GlobalAllocFlags
from phantomlilith.errors import DebuggerError, Win32Error, check_bool
from phantomlilith.window import ensure_gui_ready


def _open_clipboard(retries: int = 10) -> None:
    ensure_gui_ready()
    for _ in range(max(int(retries), 1)):
        if user32.user32.OpenClipboard(None):
            return
        time.sleep(0.02)
    raise Win32Error.from_last_error("OpenClipboard")


def get_clipboard_text() -> str:
    _open_clipboard()
    try:
        if not user32.user32.IsClipboardFormatAvailable(ClipboardFormats.CF_UNICODETEXT):
            return ""
        handle = user32.user32.GetClipboardData(ClipboardFormats.CF_UNICODETEXT)
        if not handle:
            raise Win32Error.from_last_error("GetClipboardData")
        locked = kernel32.kernel32.GlobalLock(handle)
        if not locked:
            raise Win32Error.from_last_error("GlobalLock")
        try:
            return ctypes.wstring_at(locked)
        finally:
            kernel32.kernel32.GlobalUnlock(handle)
    finally:
        user32.user32.CloseClipboard()


def set_clipboard_text(text: str) -> None:
    payload = str(text)
    encoded = payload.encode("utf-16le") + b"\x00\x00"
    handle = kernel32.kernel32.GlobalAlloc(GlobalAllocFlags.GHND, len(encoded))
    if not handle:
        raise Win32Error.from_last_error("GlobalAlloc")
    locked = kernel32.kernel32.GlobalLock(handle)
    if not locked:
        kernel32.kernel32.GlobalFree(handle)
        raise Win32Error.from_last_error("GlobalLock")
    ctypes.memmove(locked, encoded, len(encoded))
    kernel32.kernel32.GlobalUnlock(handle)
    _open_clipboard()
    try:
        check_bool(user32.user32.EmptyClipboard(), "EmptyClipboard")
        if not user32.user32.SetClipboardData(ClipboardFormats.CF_UNICODETEXT, handle):
            kernel32.kernel32.GlobalFree(handle)
            raise Win32Error.from_last_error("SetClipboardData")
        handle = None
    finally:
        user32.user32.CloseClipboard()
        if handle:
            kernel32.kernel32.GlobalFree(handle)


def clear_clipboard() -> None:
    _open_clipboard()
    try:
        check_bool(user32.user32.EmptyClipboard(), "EmptyClipboard")
    finally:
        user32.user32.CloseClipboard()


def wait_until(predicate, *, timeout: float = 5.0, interval: float = 0.05):
    deadline = time.monotonic() + float(timeout)
    last = None
    while True:
        last = predicate()
        if last:
            return last
        if time.monotonic() >= deadline:
            raise DebuggerError("wait_until timed out")
        time.sleep(max(float(interval), 0.0))
