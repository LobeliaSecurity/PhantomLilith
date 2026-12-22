import ctypes
import ctypes.wintypes

from phantomlilith.structs.base import Structure


class MEMORY_BASIC_INFORMATION64(Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_ulonglong),
        ("AllocationBase", ctypes.c_ulonglong),
        ("AllocationProtect", ctypes.wintypes.DWORD),
        ("PartitionId", ctypes.wintypes.WORD),
        ("RegionSize", ctypes.c_ulonglong),
        ("State", ctypes.wintypes.DWORD),
        ("Protect", ctypes.wintypes.DWORD),
        ("Type", ctypes.wintypes.DWORD),
    ]


MEMORY_BASIC_INFORMATION = MEMORY_BASIC_INFORMATION64


class MODULEINFO(Structure):
    _fields_ = [
        ("lpBaseOfDll", ctypes.c_void_p),
        ("SizeOfImage", ctypes.wintypes.DWORD),
        ("EntryPoint", ctypes.c_void_p),
    ]


class THREADENTRY32(Structure):
    _fields_ = [
        ("dwSize", ctypes.wintypes.DWORD),
        ("cntUsage", ctypes.wintypes.DWORD),
        ("th32ThreadID", ctypes.wintypes.DWORD),
        ("th32OwnerProcessID", ctypes.wintypes.DWORD),
        ("tpBasePri", ctypes.wintypes.LONG),
        ("tpDeltaPri", ctypes.wintypes.LONG),
        ("dwFlags", ctypes.wintypes.DWORD),
    ]


class HEAPLIST32(Structure):
    _fields_ = [
        ("dwSize", ctypes.c_size_t),
        ("th32ProcessID", ctypes.wintypes.DWORD),
        ("th32HeapID", ctypes.c_size_t),
        ("dwFlags", ctypes.wintypes.DWORD),
    ]


class HEAPENTRY32(Structure):
    _fields_ = [
        ("dwSize", ctypes.c_size_t),
        ("hHandle", ctypes.c_void_p),
        ("dwAddress", ctypes.c_size_t),
        ("dwBlockSize", ctypes.c_size_t),
        ("dwFlags", ctypes.wintypes.DWORD),
        ("dwLockCount", ctypes.wintypes.DWORD),
        ("dwResvd", ctypes.wintypes.DWORD),
        ("th32ProcessID", ctypes.wintypes.DWORD),
        ("th32HeapID", ctypes.c_size_t),
    ]
