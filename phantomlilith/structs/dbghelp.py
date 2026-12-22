from __future__ import annotations

import ctypes
import ctypes.wintypes

from phantomlilith.structs.base import Structure

DWORD = ctypes.wintypes.DWORD
DWORD64 = ctypes.c_ulonglong
ULONG = ctypes.wintypes.ULONG
ULONG64 = ctypes.c_ulonglong
BOOL = ctypes.wintypes.BOOL
CHAR = ctypes.c_char
PVOID = ctypes.c_void_p


class ADDRESS64(Structure):
    _fields_ = [
        ("Offset", DWORD64),
        ("Segment", ctypes.wintypes.WORD),
        ("Mode", DWORD),
    ]


class KDHELP64(Structure):
    _fields_ = [
        ("Thread", DWORD64),
        ("ThCallbackStack", DWORD),
        ("ThCallbackBStore", DWORD),
        ("NextCallback", DWORD),
        ("FramePointer", DWORD),
        ("KiCallUserMode", DWORD64),
        ("KeUserCallbackDispatcher", DWORD64),
        ("SystemRangeStart", DWORD64),
        ("KiUserExceptionDispatcher", DWORD64),
        ("StackBase", DWORD64),
        ("StackLimit", DWORD64),
        ("BuildVersion", DWORD),
        ("Reserved0", DWORD),
        ("Reserved1", DWORD64 * 4),
    ]


class STACKFRAME64(Structure):
    _fields_ = [
        ("AddrPC", ADDRESS64),
        ("AddrReturn", ADDRESS64),
        ("AddrFrame", ADDRESS64),
        ("AddrStack", ADDRESS64),
        ("AddrBStore", ADDRESS64),
        ("FuncTableEntry", PVOID),
        ("Params", DWORD64 * 4),
        ("Far", BOOL),
        ("Virtual", BOOL),
        ("Reserved", DWORD64 * 3),
        ("KdHelp", KDHELP64),
    ]


class SYMBOL_INFO(Structure):
    _fields_ = [
        ("SizeOfStruct", ULONG),
        ("TypeIndex", ULONG),
        ("Reserved", ULONG64 * 2),
        ("Index", ULONG),
        ("Size", ULONG),
        ("ModBase", ULONG64),
        ("Flags", ULONG),
        ("Value", ULONG64),
        ("Address", ULONG64),
        ("Register", ULONG),
        ("Scope", ULONG),
        ("Tag", ULONG),
        ("NameLen", ULONG),
        ("MaxNameLen", ULONG),
        ("Name", CHAR * 1024),
    ]


class IMAGEHLP_LINE64(Structure):
    _fields_ = [
        ("SizeOfStruct", DWORD),
        ("Key", PVOID),
        ("LineNumber", DWORD),
        ("FileName", ctypes.c_char_p),
        ("Address", DWORD64),
    ]


AddrModeFlat = 3
SYMOPT_UNDNAME = 0x00000002
SYMOPT_DEFERRED_LOADS = 0x00000004
SYMOPT_LOAD_LINES = 0x00000010
MAX_SYM_NAME = 1024
