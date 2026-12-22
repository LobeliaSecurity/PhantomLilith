"""PhantomLilith: Windows 64-bit user-mode debugger implemented with ctypes."""

from phantomlilith import defines, structs
from phantomlilith.breakpoint import Breakpoint
from phantomlilith.capture import Frame, screenshot, stream_frames
from phantomlilith.debug import DebugSession, attach, launch
from phantomlilith.errors import DebuggerError, NtStatusError, PhantomLilithError, Win32Error
from phantomlilith.input import click, double_click, drag, hotkey, key, move, scroll, type_text
from phantomlilith.memory import MemoryMap, MemoryRegion
from phantomlilith.process import Module, Process, ProcessSnapshot, Thread, find_process, list_processes, open_process
from phantomlilith.scan import ScanSession, SearchHit
from phantomlilith.window import MonitorInfo, Rect, WindowInfo, list_monitors, list_windows

__all__ = [
    "Breakpoint",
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
    "stream_frames",
    "structs",
    "type_text",
]
