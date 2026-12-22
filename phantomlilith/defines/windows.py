from phantomlilith.defines.base import DefineMapping, DefineUtilClass


AnysizeArray = DefineUtilClass(
    DefineMapping(
        {
            "ANYSIZE_ARRAY": 1,
        }
    )
)

Infinite = DefineUtilClass(
    DefineMapping(
        {
            "INFINITE": 0xFFFFFFFF,
        }
    )
)

DebugEventCodes = DefineUtilClass(
    DefineMapping(
        {
            "EXCEPTION_DEBUG_EVENT": 1,
            "CREATE_THREAD_DEBUG_EVENT": 2,
            "CREATE_PROCESS_DEBUG_EVENT": 3,
            "EXIT_THREAD_DEBUG_EVENT": 4,
            "EXIT_PROCESS_DEBUG_EVENT": 5,
            "LOAD_DLL_DEBUG_EVENT": 6,
            "UNLOAD_DLL_DEBUG_EVENT": 7,
            "OUTPUT_DEBUG_STRING_EVENT": 8,
            "RIP_EVENT": 9,
        }
    )
)

PrivilegeAttributes = DefineUtilClass(
    DefineMapping(
        {
            "SE_PRIVILEGE_ENABLED_BY_DEFAULT ": 0x00000001,
            "SE_PRIVILEGE_ENABLED": 0x00000002,
            "SE_PRIVILEGE_REMOVED": 0X00000004,
            "SE_PRIVILEGE_USED_FOR_ACCES": 0x80000000,
            "SE_PRIVILEGE_VALID_ATTRIBUTES": (0x00000001 | 0x00000002 | 0X00000004 | 0x80000000),
        }
    )
)

AccessTypes = DefineUtilClass(
    DefineMapping(
        {
            "DELETE": 0x00010000,
            "READ_CONTROL": 0x00020000,
            "WRITE_DAC": 0x00040000,
            "WRITE_OWNER": 0x00080000,
            "SYNCHRONIZE": 0x00100000,
            "STANDARD_RIGHTS_REQUIRED": 0x000F0000,
            "STANDARD_RIGHTS_READ": 0x00020000,
            "STANDARD_RIGHTS_WRITE": 0x00020000,
            "STANDARD_RIGHTS_EXECUTE": 0x00020000,
            "STANDARD_RIGHTS_ALL": 0x001F0000,
            "SPECIFIC_RIGHTS_ALL": 0x0000FFFF,
            "ACCESS_SYSTEM_SECURITY": 0x01000000,
            "MAXIMUM_ALLOWED": 0x02000000,
        }
    )
)

DesiredAccess = DefineUtilClass(
    DefineMapping(
        {
            "PROCESS_TERMINATE": 0x0001,
            "PROCESS_CREATE_THREAD": 0x0002,
            "PROCESS_SET_SESSIONID": 0x0004,
            "PROCESS_VM_OPERATION": 0x0008,
            "PROCESS_VM_READ": 0x0010,
            "PROCESS_VM_WRITE": 0x0020,
            "PROCESS_DUP_HANDLE": 0x0040,
            "PROCESS_CREATE_PROCESS": 0x0080,
            "PROCESS_SET_QUOTA": 0x0100,
            "PROCESS_SET_INFORMATION": 0x0200,
            "PROCESS_QUERY_INFORMATION": 0x0400,
            "PROCESS_SUSPEND_RESUME": 0x0800,
            "PROCESS_QUERY_LIMITED_INFORMATION": 0x1000,
            "PROCESS_ALL_ACCESS": (AccessTypes.STANDARD_RIGHTS_REQUIRED | AccessTypes.SYNCHRONIZE | 0xFFFF),
            "THREAD_TERMINATE": 0x0001,
            "THREAD_SUSPEND_RESUME": 0x0002,
            "THREAD_GET_CONTEXT": 0x0008,
            "THREAD_SET_CONTEXT": 0x0010,
            "THREAD_QUERY_INFORMATION": 0x0040,
            "THREAD_SET_INFORMATION": 0x0020,
            "THREAD_SET_THREAD_TOKEN": 0x0080,
            "THREAD_IMPERSONATE": 0x0100,
            "THREAD_DIRECT_IMPERSONATION": 0x0200,
            "THREAD_SET_LIMITED_INFORMATION": 0x0400,
            "THREAD_QUERY_LIMITED_INFORMATION": 0x0800,
            "THREAD_ALL_ACCESS": (AccessTypes.STANDARD_RIGHTS_REQUIRED | AccessTypes.SYNCHRONIZE | 0xFFFF),
            "JOB_OBJECT_ASSIGN_PROCESS": 0x0001,
            "JOB_OBJECT_SET_ATTRIBUTES": 0x0002,
            "JOB_OBJECT_QUERY": 0x0004,
            "JOB_OBJECT_TERMINATE": 0x0008,
            "JOB_OBJECT_SET_SECURITY_ATTRIBUTES": 0x0010,
            "JOB_OBJECT_ALL_ACCESS": (AccessTypes.STANDARD_RIGHTS_REQUIRED | AccessTypes.SYNCHRONIZE | 0x1F),
        }
    )
)

ContextFlags = DefineUtilClass(
    DefineMapping(
        {
            "CONTEXT_AMD64": 0x100000,
            "CONTEXT_CONTROL": (0x100000 | 0x1),
            "CONTEXT_INTEGER": (0x100000 | 0x2),
            "CONTEXT_SEGMENTS": (0x100000 | 0x4),
            "CONTEXT_FLOATING_POINT": (0x100000 | 0x8),
            "CONTEXT_DEBUG_REGISTERS": (0x100000 | 0x10),
            "CONTEXT_FULL": ((0x100000 | 0x1) | (0x100000 | 0x2) | (0x100000 | 0x8)),
            "CONTEXT_ALL": ((0x100000 | 0x1) | (0x100000 | 0x2) | (0x100000 | 0x4) | (0x100000 | 0x8) | (0x100000 | 0x10)),
            "CONTEXT_XSTATE": (0x100000 | 0x20),
            "CONTEXT_EXCEPTION_ACTIVE": 0x8000000,
            "CONTEXT_SERVICE_ACTIVE": 0x10000000,
            "CONTEXT_EXCEPTION_REQUEST": 0x40000000,
            "CONTEXT_EXCEPTION_REPORTING": 0x80000000,
        }
    )
)

CreateToolhelp32SnapshotFlags = DefineUtilClass(
    DefineMapping(
        {
            "TH32CS_SNAPHEAPLIST": 0x00000001,
            "TH32CS_SNAPPROCESS": 0x00000002,
            "TH32CS_SNAPTHREAD": 0x00000004,
            "TH32CS_SNAPMODULE": 0x00000008,
            "TH32CS_SNAPMODULE32": 0x00000010,
            "TH32CS_SNAPALL": (0x00000001 | 0x00000002 | 0x00000004 | 0x00000008),
            "TH32CS_INHERIT": 0x80000000,
        }
    )
)

TimeoutInterval = DefineUtilClass(
    DefineMapping(
        {
            "WAIT_OBJECT_0": 0x00000000,
            "WAIT_ABANDONED": 0x00000080,
            "WAIT_TIMEOUT": 0x00000102,
            "WAIT_FAILED": 0xFFFFFFFF,
        }
    )
)

MemoryProtection = DefineUtilClass(
    DefineMapping(
        {
            "PAGE_NOACCESS": 0x0001,
            "PAGE_READONLY": 0x0002,
            "PAGE_READWRITE": 0x0004,
            "PAGE_WRITECOPY": 0x0008,
            "PAGE_EXECUTE": 0x0010,
            "PAGE_EXECUTE_READ": 0x0020,
            "PAGE_EXECUTE_READWRITE": 0x0040,
            "PAGE_EXECUTE_WRITECOPY": 0x0080,
            "PAGE_GUARD": 0x0100,
            "PAGE_NOCACHE": 0x0200,
        }
    )
)

ProcessInformationClass = DefineUtilClass(
    DefineMapping(
        {
            "ProcessBasicInformation": 0x00,
            "ProcessWow64Information": 26,
        }
    )
)

EnumProcessModulesFilterFlag = DefineUtilClass(
    DefineMapping(
        {
            "LIST_MODULES_32BIT": 0x01,
            "LIST_MODULES_64BIT": 0x02,
            "LIST_MODULES_ALL": 0x03,
            "LIST_MODULES_DEFAULT": 0x00,
        }
    )
)

CreateProcessFlags = DefineUtilClass(
    DefineMapping(
        {
            "DEBUG_PROCESS": 0x00000001,
            "DEBUG_ONLY_THIS_PROCESS": 0x00000002,
            "CREATE_SUSPENDED": 0x00000004,
            "CREATE_UNICODE_ENVIRONMENT": 0x00000400,
            "CREATE_NEW_CONSOLE": 0x00000010,
        }
    )
)

MemoryState = DefineUtilClass(
    DefineMapping(
        {
            "MEM_COMMIT": 0x1000,
            "MEM_RESERVE": 0x2000,
            "MEM_DECOMMIT": 0x4000,
            "MEM_RELEASE": 0x8000,
            "MEM_FREE": 0x10000,
            "MEM_PRIVATE": 0x20000,
            "MEM_MAPPED": 0x40000,
            "MEM_IMAGE": 0x1000000,
        }
    )
)

TokenAccess = DefineUtilClass(
    DefineMapping(
        {
            "TOKEN_QUERY": 0x0008,
            "TOKEN_ADJUST_PRIVILEGES": 0x0020,
        }
    )
)

ThreadInformationClass = DefineUtilClass(
    DefineMapping(
        {
            "ThreadBasicInformation": 0x00,
        }
    )
)

FileNameFlags = DefineUtilClass(
    DefineMapping(
        {
            "FILE_NAME_NORMALIZED": 0x0,
            "VOLUME_NAME_DOS": 0x0,
        }
    )
)

DebugRegister = DefineUtilClass(
    DefineMapping(
        {
            "DR7_LOCAL_EXACT": 0x00000100,
            "TRAP_FLAG": 0x00000100,
        }
    )
)

STARTUPINFO_FLAGS = DefineUtilClass(
    DefineMapping(
        {
            "STARTF_USESHOWWINDOW": 0x00000001,
        }
    )
)

SE_DEBUG_NAME = "SeDebugPrivilege"
PAGE_SIZE = 0x1000
CONTEXT_ALIGNMENT = 16
