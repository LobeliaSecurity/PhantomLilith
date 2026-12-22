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

GuiRasterOp = DefineUtilClass(
    DefineMapping(
        {
            "SRCCOPY": 0x00CC0020,
            "CAPTUREBLT": 0x40000000,
        }
    )
)

PrintWindowFlags = DefineUtilClass(
    DefineMapping(
        {
            "PW_CLIENTONLY": 0x00000001,
            "PW_RENDERFULLCONTENT": 0x00000002,
        }
    )
)

SystemMetrics = DefineUtilClass(
    DefineMapping(
        {
            "SM_CXSCREEN": 0,
            "SM_CYSCREEN": 1,
            "SM_XVIRTUALSCREEN": 76,
            "SM_YVIRTUALSCREEN": 77,
            "SM_CXVIRTUALSCREEN": 78,
            "SM_CYVIRTUALSCREEN": 79,
            "SM_CMONITORS": 80,
        }
    )
)

MonitorFlags = DefineUtilClass(
    DefineMapping(
        {
            "MONITORINFOF_PRIMARY": 0x00000001,
            "MONITOR_DEFAULTTONULL": 0x00000000,
            "MONITOR_DEFAULTTOPRIMARY": 0x00000001,
            "MONITOR_DEFAULTTONEAREST": 0x00000002,
        }
    )
)

ShowWindowCommands = DefineUtilClass(
    DefineMapping(
        {
            "SW_HIDE": 0,
            "SW_SHOWNORMAL": 1,
            "SW_SHOWMINIMIZED": 2,
            "SW_SHOWMAXIMIZED": 3,
            "SW_SHOWNOACTIVATE": 4,
            "SW_SHOW": 5,
            "SW_MINIMIZE": 6,
            "SW_SHOWMINNOACTIVE": 7,
            "SW_SHOWNA": 8,
            "SW_RESTORE": 9,
        }
    )
)

DibColors = DefineUtilClass(
    DefineMapping(
        {
            "DIB_RGB_COLORS": 0,
            "DIB_PAL_COLORS": 1,
            "BI_RGB": 0,
        }
    )
)

InputTypes = DefineUtilClass(
    DefineMapping(
        {
            "INPUT_MOUSE": 0,
            "INPUT_KEYBOARD": 1,
            "INPUT_HARDWARE": 2,
        }
    )
)

MouseEventFlags = DefineUtilClass(
    DefineMapping(
        {
            "MOUSEEVENTF_MOVE": 0x0001,
            "MOUSEEVENTF_LEFTDOWN": 0x0002,
            "MOUSEEVENTF_LEFTUP": 0x0004,
            "MOUSEEVENTF_RIGHTDOWN": 0x0008,
            "MOUSEEVENTF_RIGHTUP": 0x0010,
            "MOUSEEVENTF_MIDDLEDOWN": 0x0020,
            "MOUSEEVENTF_MIDDLEUP": 0x0040,
            "MOUSEEVENTF_XDOWN": 0x0080,
            "MOUSEEVENTF_XUP": 0x0100,
            "MOUSEEVENTF_WHEEL": 0x0800,
            "MOUSEEVENTF_HWHEEL": 0x1000,
            "MOUSEEVENTF_MOVE_NOCOALESCE": 0x2000,
            "MOUSEEVENTF_VIRTUALDESK": 0x4000,
            "MOUSEEVENTF_ABSOLUTE": 0x8000,
        }
    )
)

KeyEventFlags = DefineUtilClass(
    DefineMapping(
        {
            "KEYEVENTF_EXTENDEDKEY": 0x0001,
            "KEYEVENTF_KEYUP": 0x0002,
            "KEYEVENTF_UNICODE": 0x0004,
            "KEYEVENTF_SCANCODE": 0x0008,
        }
    )
)

VirtualKeys = DefineUtilClass(
    DefineMapping(
        {
            "VK_LBUTTON": 0x01,
            "VK_RBUTTON": 0x02,
            "VK_CANCEL": 0x03,
            "VK_MBUTTON": 0x04,
            "VK_BACK": 0x08,
            "VK_TAB": 0x09,
            "VK_CLEAR": 0x0C,
            "VK_RETURN": 0x0D,
            "VK_SHIFT": 0x10,
            "VK_CONTROL": 0x11,
            "VK_MENU": 0x12,
            "VK_PAUSE": 0x13,
            "VK_CAPITAL": 0x14,
            "VK_ESCAPE": 0x1B,
            "VK_SPACE": 0x20,
            "VK_PRIOR": 0x21,
            "VK_NEXT": 0x22,
            "VK_END": 0x23,
            "VK_HOME": 0x24,
            "VK_LEFT": 0x25,
            "VK_UP": 0x26,
            "VK_RIGHT": 0x27,
            "VK_DOWN": 0x28,
            "VK_SNAPSHOT": 0x2C,
            "VK_INSERT": 0x2D,
            "VK_DELETE": 0x2E,
            "VK_LWIN": 0x5B,
            "VK_RWIN": 0x5C,
            "VK_NUMPAD0": 0x60,
            "VK_NUMPAD1": 0x61,
            "VK_NUMPAD2": 0x62,
            "VK_NUMPAD3": 0x63,
            "VK_NUMPAD4": 0x64,
            "VK_NUMPAD5": 0x65,
            "VK_NUMPAD6": 0x66,
            "VK_NUMPAD7": 0x67,
            "VK_NUMPAD8": 0x68,
            "VK_NUMPAD9": 0x69,
            "VK_MULTIPLY": 0x6A,
            "VK_ADD": 0x6B,
            "VK_SUBTRACT": 0x6D,
            "VK_DECIMAL": 0x6E,
            "VK_DIVIDE": 0x6F,
            "VK_F1": 0x70,
            "VK_F2": 0x71,
            "VK_F3": 0x72,
            "VK_F4": 0x73,
            "VK_F5": 0x74,
            "VK_F6": 0x75,
            "VK_F7": 0x76,
            "VK_F8": 0x77,
            "VK_F9": 0x78,
            "VK_F10": 0x79,
            "VK_F11": 0x7A,
            "VK_F12": 0x7B,
            "VK_LSHIFT": 0xA0,
            "VK_RSHIFT": 0xA1,
            "VK_LCONTROL": 0xA2,
            "VK_RCONTROL": 0xA3,
            "VK_LMENU": 0xA4,
            "VK_RMENU": 0xA5,
        }
    )
)

SetWindowPosFlags = DefineUtilClass(
    DefineMapping(
        {
            "SWP_NOSIZE": 0x0001,
            "SWP_NOMOVE": 0x0002,
            "SWP_NOZORDER": 0x0004,
            "SWP_NOACTIVATE": 0x0010,
            "SWP_SHOWWINDOW": 0x0040,
        }
    )
)

ClipboardFormats = DefineUtilClass(
    DefineMapping(
        {
            "CF_TEXT": 1,
            "CF_UNICODETEXT": 13,
        }
    )
)

GlobalAllocFlags = DefineUtilClass(
    DefineMapping(
        {
            "GMEM_FIXED": 0x0000,
            "GMEM_MOVEABLE": 0x0002,
            "GMEM_ZEROINIT": 0x0040,
            "GHND": 0x0042,
        }
    )
)

HookIds = DefineUtilClass(
    DefineMapping(
        {
            "WH_KEYBOARD_LL": 13,
            "WH_MOUSE_LL": 14,
        }
    )
)

LowLevelHookFlags = DefineUtilClass(
    DefineMapping(
        {
            "LLKHF_INJECTED": 0x00000010,
            "LLKHF_LOWER_IL_INJECTED": 0x00000002,
            "LLMHF_INJECTED": 0x00000001,
            "LLMHF_LOWER_IL_INJECTED": 0x00000002,
        }
    )
)

WindowMessages = DefineUtilClass(
    DefineMapping(
        {
            "WM_QUIT": 0x0012,
            "WM_KEYDOWN": 0x0100,
            "WM_KEYUP": 0x0101,
            "WM_SYSKEYDOWN": 0x0104,
            "WM_SYSKEYUP": 0x0105,
            "WM_MOUSEMOVE": 0x0200,
            "WM_LBUTTONDOWN": 0x0201,
            "WM_LBUTTONUP": 0x0202,
            "WM_RBUTTONDOWN": 0x0204,
            "WM_RBUTTONUP": 0x0205,
            "WM_MBUTTONDOWN": 0x0207,
            "WM_MBUTTONUP": 0x0208,
            "WM_MOUSEWHEEL": 0x020A,
            "WM_XBUTTONDOWN": 0x020B,
            "WM_XBUTTONUP": 0x020C,
            "WM_MOUSEHWHEEL": 0x020E,
            "WM_NCMOUSEMOVE": 0x00A0,
            "WM_NCLBUTTONDOWN": 0x00A1,
            "WM_NCRBUTTONDOWN": 0x00A4,
            "WM_NCMBUTTONDOWN": 0x00A7,
        }
    )
)

CCHDEVICENAME = 32
WHEEL_DELTA = 120
DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
GENERIC_WRITE = 0x40000000
CREATE_ALWAYS = 2
FILE_ATTRIBUTE_NORMAL = 0x80
INPUT_EXTRA_INFO = 0x504C4854
