from __future__ import annotations

import ctypes
import ctypes.wintypes

from phantomlilith.errors import check_bool
from phantomlilith.structs.memory import MODULEINFO

psapi = ctypes.WinDLL("psapi", use_last_error=True)

HANDLE = ctypes.c_void_p
BOOL = ctypes.wintypes.BOOL
DWORD = ctypes.wintypes.DWORD
HMODULE = ctypes.c_void_p
LPWSTR = ctypes.wintypes.LPWSTR

psapi.EnumProcesses.argtypes = [
    ctypes.POINTER(DWORD),
    DWORD,
    ctypes.POINTER(DWORD),
]
psapi.EnumProcesses.restype = BOOL

psapi.EnumProcessModulesEx.argtypes = [
    HANDLE,
    ctypes.POINTER(HMODULE),
    DWORD,
    ctypes.POINTER(DWORD),
    DWORD,
]
psapi.EnumProcessModulesEx.restype = BOOL

psapi.GetModuleInformation.argtypes = [
    HANDLE,
    HMODULE,
    ctypes.POINTER(MODULEINFO),
    DWORD,
]
psapi.GetModuleInformation.restype = BOOL

psapi.GetModuleFileNameExW.argtypes = [HANDLE, HMODULE, LPWSTR, DWORD]
psapi.GetModuleFileNameExW.restype = DWORD


def enum_processes() -> list[int]:
    size = 1024
    while True:
        buf = (DWORD * size)()
        needed = DWORD()
        check_bool(
            psapi.EnumProcesses(buf, ctypes.sizeof(buf), ctypes.byref(needed)),
            "EnumProcesses",
        )
        count = needed.value // ctypes.sizeof(DWORD)
        if count < size:
            return [int(buf[i]) for i in range(count) if buf[i]]
        size *= 2


def enum_process_modules(process: int, filter_flag: int) -> list[int]:
    needed = DWORD()
    check_bool(
        psapi.EnumProcessModulesEx(process, None, 0, ctypes.byref(needed), filter_flag),
        "EnumProcessModulesEx",
    )
    count = max(needed.value // ctypes.sizeof(HMODULE), 1)
    while True:
        buf = (HMODULE * count)()
        check_bool(
            psapi.EnumProcessModulesEx(
                process,
                buf,
                ctypes.sizeof(buf),
                ctypes.byref(needed),
                filter_flag,
            ),
            "EnumProcessModulesEx",
        )
        actual = needed.value // ctypes.sizeof(HMODULE)
        if actual <= count:
            return [int(buf[i]) for i in range(actual) if buf[i]]
        count = actual
