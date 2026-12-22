from __future__ import annotations

import ctypes
import ctypes.wintypes

from phantomlilith.structs.context import CONTEXT
from phantomlilith.structs.dbghelp import IMAGEHLP_LINE64, STACKFRAME64, SYMBOL_INFO

dbghelp = ctypes.WinDLL("dbghelp", use_last_error=True)

HANDLE = ctypes.c_void_p
BOOL = ctypes.wintypes.BOOL
DWORD = ctypes.wintypes.DWORD
DWORD64 = ctypes.c_ulonglong
LPCSTR = ctypes.c_char_p
LPCWSTR = ctypes.wintypes.LPCWSTR

dbghelp.SymSetOptions.argtypes = [DWORD]
dbghelp.SymSetOptions.restype = DWORD

dbghelp.SymInitialize.argtypes = [HANDLE, LPCSTR, BOOL]
dbghelp.SymInitialize.restype = BOOL

dbghelp.SymCleanup.argtypes = [HANDLE]
dbghelp.SymCleanup.restype = BOOL

dbghelp.SymLoadModuleEx.argtypes = [
    HANDLE,
    HANDLE,
    ctypes.c_char_p,
    ctypes.c_char_p,
    DWORD64,
    DWORD,
    ctypes.c_void_p,
    DWORD,
]
dbghelp.SymLoadModuleEx.restype = DWORD64

dbghelp.SymFromAddr.argtypes = [HANDLE, DWORD64, ctypes.POINTER(DWORD64), ctypes.POINTER(SYMBOL_INFO)]
dbghelp.SymFromAddr.restype = BOOL

dbghelp.SymFromName.argtypes = [HANDLE, ctypes.c_char_p, ctypes.POINTER(SYMBOL_INFO)]
dbghelp.SymFromName.restype = BOOL

dbghelp.SymGetLineFromAddr64.argtypes = [
    HANDLE,
    DWORD64,
    ctypes.POINTER(DWORD),
    ctypes.POINTER(IMAGEHLP_LINE64),
]
dbghelp.SymGetLineFromAddr64.restype = BOOL

dbghelp.StackWalk64.argtypes = [
    DWORD,
    HANDLE,
    HANDLE,
    ctypes.POINTER(STACKFRAME64),
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_void_p,
]
dbghelp.StackWalk64.restype = BOOL

dbghelp.SymFunctionTableAccess64.argtypes = [HANDLE, DWORD64]
dbghelp.SymFunctionTableAccess64.restype = ctypes.c_void_p

dbghelp.SymGetModuleBase64.argtypes = [HANDLE, DWORD64]
dbghelp.SymGetModuleBase64.restype = DWORD64

dbghelp.MiniDumpWriteDump.argtypes = [
    HANDLE,
    DWORD,
    HANDLE,
    DWORD,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_void_p,
]
dbghelp.MiniDumpWriteDump.restype = BOOL

MiniDumpNormal = 0x00000000
MiniDumpWithDataSegs = 0x00000001
MiniDumpWithFullMemory = 0x00000002
MiniDumpWithHandleData = 0x00000004
MiniDumpWithThreadInfo = 0x00001000
