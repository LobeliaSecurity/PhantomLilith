"""PhantomLilith: Windows 64-bit user-mode debugger implemented with ctypes."""

from phantomlilith import defines, structs
from phantomlilith.breakpoint import Breakpoint
from phantomlilith.debug import DebugSession, attach, launch
from phantomlilith.errors import DebuggerError, NtStatusError, PhantomLilithError, Win32Error
from phantomlilith.memory import MemoryMap, MemoryRegion
from phantomlilith.process import Module, Process, ProcessSnapshot, Thread, find_process, list_processes, open_process

__all__ = [
    "Breakpoint",
    "DebugSession",
    "DebuggerError",
    "MemoryMap",
    "MemoryRegion",
    "Module",
    "NtStatusError",
    "PhantomLilithError",
    "Process",
    "ProcessSnapshot",
    "Thread",
    "Win32Error",
    "attach",
    "defines",
    "find_process",
    "launch",
    "list_processes",
    "open_process",
    "structs",
]
