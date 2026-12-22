from __future__ import annotations

import ctypes
import ctypes.wintypes

from phantomlilith.errors import check_bool, check_handle
from phantomlilith.structs.debug import DEBUG_EVENT
from phantomlilith.structs.memory import MEMORY_BASIC_INFORMATION
from phantomlilith.structs.process import PROCESS_INFORMATION, STARTUPINFOW

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

HANDLE = ctypes.c_void_p
BOOL = ctypes.wintypes.BOOL
DWORD = ctypes.wintypes.DWORD
SIZE_T = ctypes.c_size_t
LPCVOID = ctypes.c_void_p
LPVOID = ctypes.c_void_p
LPCWSTR = ctypes.wintypes.LPCWSTR
LPWSTR = ctypes.wintypes.LPWSTR

kernel32.CloseHandle.argtypes = [HANDLE]
kernel32.CloseHandle.restype = BOOL

kernel32.GetLastError.argtypes = []
kernel32.GetLastError.restype = DWORD

kernel32.OpenProcess.argtypes = [DWORD, BOOL, DWORD]
kernel32.OpenProcess.restype = HANDLE

kernel32.OpenThread.argtypes = [DWORD, BOOL, DWORD]
kernel32.OpenThread.restype = HANDLE

kernel32.CreateProcessW.argtypes = [
    LPCWSTR,
    LPWSTR,
    ctypes.c_void_p,
    ctypes.c_void_p,
    BOOL,
    DWORD,
    ctypes.c_void_p,
    LPCWSTR,
    ctypes.POINTER(STARTUPINFOW),
    ctypes.POINTER(PROCESS_INFORMATION),
]
kernel32.CreateProcessW.restype = BOOL

kernel32.TerminateProcess.argtypes = [HANDLE, ctypes.wintypes.UINT]
kernel32.TerminateProcess.restype = BOOL

kernel32.GetExitCodeProcess.argtypes = [HANDLE, ctypes.POINTER(DWORD)]
kernel32.GetExitCodeProcess.restype = BOOL

kernel32.IsWow64Process.argtypes = [HANDLE, ctypes.POINTER(BOOL)]
kernel32.IsWow64Process.restype = BOOL

kernel32.QueryFullProcessImageNameW.argtypes = [
    HANDLE,
    DWORD,
    LPWSTR,
    ctypes.POINTER(DWORD),
]
kernel32.QueryFullProcessImageNameW.restype = BOOL

kernel32.GetFinalPathNameByHandleW.argtypes = [HANDLE, LPWSTR, DWORD, DWORD]
kernel32.GetFinalPathNameByHandleW.restype = DWORD

kernel32.GetCurrentProcess.argtypes = []
kernel32.GetCurrentProcess.restype = HANDLE

kernel32.GetCurrentProcessId.argtypes = []
kernel32.GetCurrentProcessId.restype = DWORD

kernel32.DebugActiveProcess.argtypes = [DWORD]
kernel32.DebugActiveProcess.restype = BOOL

kernel32.DebugActiveProcessStop.argtypes = [DWORD]
kernel32.DebugActiveProcessStop.restype = BOOL

kernel32.DebugSetProcessKillOnExit.argtypes = [BOOL]
kernel32.DebugSetProcessKillOnExit.restype = BOOL

kernel32.WaitForDebugEvent.argtypes = [ctypes.POINTER(DEBUG_EVENT), DWORD]
kernel32.WaitForDebugEvent.restype = BOOL

if hasattr(kernel32, "WaitForDebugEventEx"):
    kernel32.WaitForDebugEventEx.argtypes = [ctypes.POINTER(DEBUG_EVENT), DWORD]
    kernel32.WaitForDebugEventEx.restype = BOOL

kernel32.ContinueDebugEvent.argtypes = [DWORD, DWORD, DWORD]
kernel32.ContinueDebugEvent.restype = BOOL

kernel32.CreateEventW.argtypes = [ctypes.c_void_p, BOOL, BOOL, LPCWSTR]
kernel32.CreateEventW.restype = HANDLE

kernel32.SetEvent.argtypes = [HANDLE]
kernel32.SetEvent.restype = BOOL

kernel32.ResetEvent.argtypes = [HANDLE]
kernel32.ResetEvent.restype = BOOL

kernel32.WaitForMultipleObjects.argtypes = [
    DWORD,
    ctypes.POINTER(HANDLE),
    BOOL,
    DWORD,
]
kernel32.WaitForMultipleObjects.restype = DWORD

kernel32.DebugBreakProcess.argtypes = [HANDLE]
kernel32.DebugBreakProcess.restype = BOOL

kernel32.GetThreadContext.argtypes = [HANDLE, ctypes.c_void_p]
kernel32.GetThreadContext.restype = BOOL

kernel32.SetThreadContext.argtypes = [HANDLE, ctypes.c_void_p]
kernel32.SetThreadContext.restype = BOOL

kernel32.SuspendThread.argtypes = [HANDLE]
kernel32.SuspendThread.restype = DWORD

kernel32.ResumeThread.argtypes = [HANDLE]
kernel32.ResumeThread.restype = DWORD

kernel32.ReadProcessMemory.argtypes = [
    HANDLE,
    LPCVOID,
    LPVOID,
    SIZE_T,
    ctypes.POINTER(SIZE_T),
]
kernel32.ReadProcessMemory.restype = BOOL

kernel32.WriteProcessMemory.argtypes = [
    HANDLE,
    LPVOID,
    LPCVOID,
    SIZE_T,
    ctypes.POINTER(SIZE_T),
]
kernel32.WriteProcessMemory.restype = BOOL

kernel32.VirtualQueryEx.argtypes = [
    HANDLE,
    LPCVOID,
    ctypes.POINTER(MEMORY_BASIC_INFORMATION),
    SIZE_T,
]
kernel32.VirtualQueryEx.restype = SIZE_T

kernel32.VirtualProtectEx.argtypes = [
    HANDLE,
    LPVOID,
    SIZE_T,
    DWORD,
    ctypes.POINTER(DWORD),
]
kernel32.VirtualProtectEx.restype = BOOL

kernel32.VirtualAllocEx.argtypes = [HANDLE, LPVOID, SIZE_T, DWORD, DWORD]
kernel32.VirtualAllocEx.restype = LPVOID

kernel32.VirtualFreeEx.argtypes = [HANDLE, LPVOID, SIZE_T, DWORD]
kernel32.VirtualFreeEx.restype = BOOL

kernel32.FlushInstructionCache.argtypes = [HANDLE, LPCVOID, SIZE_T]
kernel32.FlushInstructionCache.restype = BOOL

kernel32.WaitForSingleObject.argtypes = [HANDLE, DWORD]
kernel32.WaitForSingleObject.restype = DWORD

kernel32.FormatMessageW.argtypes = [
    DWORD,
    ctypes.c_void_p,
    DWORD,
    DWORD,
    LPWSTR,
    DWORD,
    ctypes.c_void_p,
]
kernel32.FormatMessageW.restype = DWORD


def close_handle(handle: int) -> None:
    if handle:
        kernel32.CloseHandle(handle)


def open_process(access: int, inherit: bool, pid: int) -> int:
    return check_handle(kernel32.OpenProcess(access, inherit, pid), "OpenProcess")


def open_thread(access: int, inherit: bool, tid: int) -> int:
    return check_handle(kernel32.OpenThread(access, inherit, tid), "OpenThread")


def wait_for_debug_event(event: DEBUG_EVENT, timeout_ms: int) -> bool:
    waiter = getattr(kernel32, "WaitForDebugEventEx", None) or kernel32.WaitForDebugEvent
    return bool(waiter(ctypes.byref(event), timeout_ms))


def create_event(*, manual_reset: bool = False, initial: bool = False) -> int:
    handle = kernel32.CreateEventW(None, manual_reset, initial, None)
    return check_handle(handle, "CreateEventW")


def set_event(handle: int) -> None:
    check_bool(kernel32.SetEvent(handle), "SetEvent")


def reset_event(handle: int) -> None:
    check_bool(kernel32.ResetEvent(handle), "ResetEvent")


def continue_debug_event(pid: int, tid: int, status: int) -> None:
    check_bool(kernel32.ContinueDebugEvent(pid, tid, status), "ContinueDebugEvent")
