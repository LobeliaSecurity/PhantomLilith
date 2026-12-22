from __future__ import annotations

import ctypes
import ctypes.wintypes

from phantomlilith.errors import check_ntstatus
from phantomlilith.structs.process import PROCESS_BASIC_INFORMATION, THREAD_BASIC_INFORMATION

ntdll = ctypes.WinDLL("ntdll", use_last_error=True)

HANDLE = ctypes.c_void_p
ULONG = ctypes.wintypes.ULONG
NTSTATUS = ctypes.c_long

ntdll.NtQueryInformationProcess.argtypes = [
    HANDLE,
    ULONG,
    ctypes.c_void_p,
    ULONG,
    ctypes.POINTER(ULONG),
]
ntdll.NtQueryInformationProcess.restype = NTSTATUS

ntdll.NtQueryInformationThread.argtypes = [
    HANDLE,
    ULONG,
    ctypes.c_void_p,
    ULONG,
    ctypes.POINTER(ULONG),
]
ntdll.NtQueryInformationThread.restype = NTSTATUS


def query_process_basic_information(process: int) -> PROCESS_BASIC_INFORMATION:
    info = PROCESS_BASIC_INFORMATION()
    status = ntdll.NtQueryInformationProcess(
        process,
        0,
        ctypes.byref(info),
        ctypes.sizeof(info),
        None,
    )
    check_ntstatus(status, "NtQueryInformationProcess")
    return info


def query_wow64_peb(process: int) -> int | None:
    peb = ctypes.c_ulonglong(0)
    status = ntdll.NtQueryInformationProcess(
        process,
        26,
        ctypes.byref(peb),
        ctypes.sizeof(peb),
        None,
    )
    check_ntstatus(status, "NtQueryInformationProcess")
    return int(peb.value) or None


def query_thread_basic_information(thread: int) -> THREAD_BASIC_INFORMATION:
    info = THREAD_BASIC_INFORMATION()
    status = ntdll.NtQueryInformationThread(
        thread,
        0,
        ctypes.byref(info),
        ctypes.sizeof(info),
        None,
    )
    check_ntstatus(status, "NtQueryInformationThread")
    return info
