import ctypes
import ctypes.wintypes

from phantomlilith.structs.base import Structure
from phantomlilith.structs.process import LIST_ENTRY, UNICODE_STRING

PVOID = ctypes.c_void_p
BYTE = ctypes.wintypes.BYTE
DWORD = ctypes.wintypes.DWORD
ULONG = ctypes.wintypes.ULONG
BOOLEAN = ctypes.wintypes.BOOLEAN
USHORT = ctypes.wintypes.USHORT


class PEB_LDR_DATA(Structure):
    _fields_ = [
        ("Length", ULONG),
        ("Initialized", BOOLEAN),
        ("SsHandle", PVOID),
        ("InLoadOrderModuleList", LIST_ENTRY),
        ("InMemoryOrderModuleList", LIST_ENTRY),
        ("InInitializationOrderModuleList", LIST_ENTRY),
        ("EntryInProgress", PVOID),
        ("ShutdownInProgress", BOOLEAN),
        ("ShutdownThreadId", PVOID),
    ]


class LDR_DATA_TABLE_ENTRY(Structure):
    _fields_ = [
        ("InLoadOrderLinks", LIST_ENTRY),
        ("InMemoryOrderLinks", LIST_ENTRY),
        ("InInitializationOrderLinks", LIST_ENTRY),
        ("DllBase", PVOID),
        ("EntryPoint", PVOID),
        ("SizeOfImage", ULONG),
        ("FullDllName", UNICODE_STRING),
        ("BaseDllName", UNICODE_STRING),
        ("Flags", ULONG),
        ("LoadCount", USHORT),
        ("TlsIndex", USHORT),
        ("HashLinks", LIST_ENTRY),
        ("TimeDateStamp", ULONG),
    ]


class RTL_USER_PROCESS_PARAMETERS(Structure):
    _fields_ = [
        ("MaximumLength", ULONG),
        ("Length", ULONG),
        ("Flags", ULONG),
        ("DebugFlags", ULONG),
        ("ConsoleHandle", PVOID),
        ("ConsoleFlags", ULONG),
        ("StandardInput", PVOID),
        ("StandardOutput", PVOID),
        ("StandardError", PVOID),
        ("CurrentDirectoryPath", UNICODE_STRING),
        ("CurrentDirectoryHandle", PVOID),
        ("DllPath", UNICODE_STRING),
        ("ImagePathName", UNICODE_STRING),
        ("CommandLine", UNICODE_STRING),
        ("Environment", PVOID),
    ]


class PEB(Structure):
    _fields_ = [
        ("InheritedAddressSpace", BOOLEAN),
        ("ReadImageFileExecOptions", BOOLEAN),
        ("BeingDebugged", BOOLEAN),
        ("BitField", BOOLEAN),
        ("Padding0", BYTE * 4),
        ("Mutant", PVOID),
        ("ImageBaseAddress", PVOID),
        ("Ldr", PVOID),
        ("ProcessParameters", PVOID),
        ("SubSystemData", PVOID),
        ("ProcessHeap", PVOID),
        ("FastPebLock", PVOID),
        ("AtlThunkSListPtr", PVOID),
        ("IFEOKey", PVOID),
        ("CrossProcessFlags", ULONG),
        ("Padding1", BYTE * 4),
        ("KernelCallbackTable", PVOID),
        ("SystemReserved", DWORD),
        ("AtlThunkSListPtr32", DWORD),
        ("ApiSetMap", PVOID),
    ]


class NT_TIB(Structure):
    _fields_ = [
        ("ExceptionList", PVOID),
        ("StackBase", PVOID),
        ("StackLimit", PVOID),
        ("SubSystemTib", PVOID),
        ("FiberData", PVOID),
        ("ArbitraryUserPointer", PVOID),
        ("Self", PVOID),
    ]


class TEB(Structure):
    _fields_ = [
        ("NtTib", NT_TIB),
        ("EnvironmentPointer", PVOID),
        ("ClientIdProcess", PVOID),
        ("ClientIdThread", PVOID),
        ("ActiveRpcHandle", PVOID),
        ("ThreadLocalStoragePointer", PVOID),
        ("ProcessEnvironmentBlock", PVOID),
    ]
