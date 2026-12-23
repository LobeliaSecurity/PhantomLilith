from __future__ import annotations

import ctypes
import ctypes.wintypes

from phantomlilith.errors import check_bool, check_handle, raise_last_error
from phantomlilith.structs.debug import DEBUG_EVENT
from phantomlilith.structs.memory import HEAPENTRY32, HEAPLIST32, MEMORY_BASIC_INFORMATION, THREADENTRY32
from phantomlilith.structs.process import (
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    PROCESS_INFORMATION,
    STARTUPINFOW,
)

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

HANDLE = ctypes.c_void_p
BOOL = ctypes.wintypes.BOOL
DWORD = ctypes.wintypes.DWORD
UINT = ctypes.wintypes.UINT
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

kernel32.GetCurrentThreadId.argtypes = []
kernel32.GetCurrentThreadId.restype = DWORD

kernel32.GetModuleHandleW.argtypes = [LPCWSTR]
kernel32.GetModuleHandleW.restype = HANDLE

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

kernel32.CreateToolhelp32Snapshot.argtypes = [DWORD, DWORD]
kernel32.CreateToolhelp32Snapshot.restype = HANDLE

kernel32.Thread32First.argtypes = [HANDLE, ctypes.POINTER(THREADENTRY32)]
kernel32.Thread32First.restype = BOOL

kernel32.Thread32Next.argtypes = [HANDLE, ctypes.POINTER(THREADENTRY32)]
kernel32.Thread32Next.restype = BOOL

kernel32.Heap32ListFirst.argtypes = [HANDLE, ctypes.POINTER(HEAPLIST32)]
kernel32.Heap32ListFirst.restype = BOOL

kernel32.Heap32ListNext.argtypes = [HANDLE, ctypes.POINTER(HEAPLIST32)]
kernel32.Heap32ListNext.restype = BOOL

kernel32.Heap32First.argtypes = [ctypes.POINTER(HEAPENTRY32), DWORD, ctypes.c_size_t]
kernel32.Heap32First.restype = BOOL

kernel32.Heap32Next.argtypes = [ctypes.POINTER(HEAPENTRY32)]
kernel32.Heap32Next.restype = BOOL

kernel32.GlobalAlloc.argtypes = [UINT, SIZE_T]
kernel32.GlobalAlloc.restype = HANDLE

kernel32.GlobalLock.argtypes = [HANDLE]
kernel32.GlobalLock.restype = LPVOID

kernel32.GlobalUnlock.argtypes = [HANDLE]
kernel32.GlobalUnlock.restype = BOOL

kernel32.GlobalFree.argtypes = [HANDLE]
kernel32.GlobalFree.restype = HANDLE

kernel32.CreateFileW.argtypes = [
    LPCWSTR,
    DWORD,
    DWORD,
    ctypes.c_void_p,
    DWORD,
    DWORD,
    HANDLE,
]
kernel32.CreateFileW.restype = HANDLE

kernel32.Wow64GetThreadContext.argtypes = [HANDLE, ctypes.c_void_p]
kernel32.Wow64GetThreadContext.restype = BOOL

kernel32.Wow64SetThreadContext.argtypes = [HANDLE, ctypes.c_void_p]
kernel32.Wow64SetThreadContext.restype = BOOL

kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, LPCWSTR]
kernel32.CreateJobObjectW.restype = HANDLE

kernel32.SetInformationJobObject.argtypes = [HANDLE, ctypes.c_int, ctypes.c_void_p, DWORD]
kernel32.SetInformationJobObject.restype = BOOL

kernel32.AssignProcessToJobObject.argtypes = [HANDLE, HANDLE]
kernel32.AssignProcessToJobObject.restype = BOOL

kernel32.TerminateJobObject.argtypes = [HANDLE, UINT]
kernel32.TerminateJobObject.restype = BOOL

_JOB_LIMIT_ACTIVE_PROCESS = 0x0008
_JOB_LIMIT_JOB_MEMORY = 0x0200
_JOB_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
_JOB_EXTENDED_LIMIT_INFORMATION = 9


def create_limited_job(memory_bytes: int, process_limit: int) -> int:
    """Create a job that kills every member when its last handle closes."""
    job = check_handle(kernel32.CreateJobObjectW(None, None), "CreateJobObjectW")
    info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    info.BasicLimitInformation.LimitFlags = (
        _JOB_LIMIT_ACTIVE_PROCESS | _JOB_LIMIT_JOB_MEMORY | _JOB_LIMIT_KILL_ON_JOB_CLOSE
    )
    info.BasicLimitInformation.ActiveProcessLimit = process_limit
    info.JobMemoryLimit = memory_bytes
    try:
        check_bool(
            kernel32.SetInformationJobObject(
                job, _JOB_EXTENDED_LIMIT_INFORMATION, ctypes.byref(info), ctypes.sizeof(info)
            ),
            "SetInformationJobObject",
        )
    except Exception:
        close_handle(job)
        raise
    return job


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


def create_toolhelp_snapshot(flags: int, pid: int) -> int:
    handle = kernel32.CreateToolhelp32Snapshot(flags, pid)
    if not handle or int(handle) == ctypes.c_void_p(-1).value:
        raise_last_error("CreateToolhelp32Snapshot")
    return int(handle)


def enum_process_threads(pid: int) -> list[int]:
    from phantomlilith.defines import CreateToolhelp32SnapshotFlags

    snapshot = create_toolhelp_snapshot(CreateToolhelp32SnapshotFlags.TH32CS_SNAPTHREAD, 0)
    tids: list[int] = []
    try:
        entry = THREADENTRY32()
        entry.dwSize = ctypes.sizeof(THREADENTRY32)
        if not kernel32.Thread32First(snapshot, ctypes.byref(entry)):
            return tids
        while True:
            if int(entry.th32OwnerProcessID) == int(pid):
                tids.append(int(entry.th32ThreadID))
            if not kernel32.Thread32Next(snapshot, ctypes.byref(entry)):
                break
        return tids
    finally:
        close_handle(snapshot)


def enum_process_heaps(pid: int) -> list[tuple[int, int]]:
    from phantomlilith.defines import CreateToolhelp32SnapshotFlags

    snapshot = create_toolhelp_snapshot(
        CreateToolhelp32SnapshotFlags.TH32CS_SNAPHEAPLIST, int(pid)
    )
    heaps: list[tuple[int, int]] = []
    try:
        heap = HEAPLIST32()
        heap.dwSize = ctypes.sizeof(HEAPLIST32)
        if not kernel32.Heap32ListFirst(snapshot, ctypes.byref(heap)):
            return heaps
        while True:
            heap_id = int(heap.th32HeapID)
            entry = HEAPENTRY32()
            entry.dwSize = ctypes.sizeof(HEAPENTRY32)
            if kernel32.Heap32First(ctypes.byref(entry), int(pid), heap_id):
                while True:
                    address = int(entry.dwAddress)
                    size = int(entry.dwBlockSize)
                    if address and size:
                        heaps.append((address, size))
                    if not kernel32.Heap32Next(ctypes.byref(entry)):
                        break
            elif heap_id:
                heaps.append((heap_id, 0x1000))
            if not kernel32.Heap32ListNext(snapshot, ctypes.byref(heap)):
                break
        return heaps
    finally:
        close_handle(snapshot)
