"""PhantomLilith: Windows 64-bit user-mode debugger implemented with ctypes."""

from phantomlilith import defines, structs
from phantomlilith.breakpoint import Breakpoint
from phantomlilith.capture import CaptureSession, Frame, screenshot, stream_frames
from phantomlilith.clipboard import get_clipboard_text, set_clipboard_text
from phantomlilith.debug import DebugSession, attach, launch
from phantomlilith.errors import DebuggerError, NtStatusError, PhantomLilithError, Win32Error
from phantomlilith.input import click, double_click, drag, hotkey, key, move, scroll, type_text
from phantomlilith.memory import MemoryMap, MemoryRegion
from phantomlilith.process import Module, Process, ProcessSnapshot, Thread, find_process, list_processes, open_process
from phantomlilith.scan import ScanSession, SearchHit
from phantomlilith.window import (
    MonitorInfo,
    Rect,
    WindowInfo,
    find_window,
    list_monitors,
    list_windows,
    wait_until,
    wait_window,
)

__all__ = [
    "Breakpoint",
    "CaptureSession",
    "DebugSession",
    "DebuggerError",
    "Frame",
    "MemoryMap",
    "MemoryRegion",
    "Module",
    "MonitorInfo",
    "Rect",
    "ScanSession",
    "SearchHit",
    "NtStatusError",
    "PhantomLilithError",
    "Process",
    "ProcessSnapshot",
    "Thread",
    "Win32Error",
    "WindowInfo",
    "attach",
    "click",
    "defines",
    "double_click",
    "drag",
    "find_process",
    "find_window",
    "get_clipboard_text",
    "hotkey",
    "key",
    "launch",
    "list_monitors",
    "list_processes",
    "list_windows",
    "move",
    "open_process",
    "screenshot",
    "scroll",
    "set_clipboard_text",
    "stream_frames",
    "structs",
    "type_text",
    "wait_until",
    "wait_window",
]
