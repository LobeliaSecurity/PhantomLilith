from __future__ import annotations

import ctypes
import ctypes.wintypes

from phantomlilith.errors import check_bool
from phantomlilith.structs.token import LUID, TOKEN_PRIVILEGES

advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

HANDLE = ctypes.c_void_p
BOOL = ctypes.wintypes.BOOL
DWORD = ctypes.wintypes.DWORD
LPCWSTR = ctypes.wintypes.LPCWSTR

advapi32.OpenProcessToken.argtypes = [HANDLE, DWORD, ctypes.POINTER(HANDLE)]
advapi32.OpenProcessToken.restype = BOOL

advapi32.LookupPrivilegeValueW.argtypes = [LPCWSTR, LPCWSTR, ctypes.POINTER(LUID)]
advapi32.LookupPrivilegeValueW.restype = BOOL

advapi32.AdjustTokenPrivileges.argtypes = [
    HANDLE,
    BOOL,
    ctypes.POINTER(TOKEN_PRIVILEGES),
    DWORD,
    ctypes.c_void_p,
    ctypes.c_void_p,
]
advapi32.AdjustTokenPrivileges.restype = BOOL


def open_process_token(process: int, access: int) -> int:
    token = HANDLE()
    check_bool(
        advapi32.OpenProcessToken(process, access, ctypes.byref(token)),
        "OpenProcessToken",
    )
    return int(token.value)
