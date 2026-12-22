from __future__ import annotations

import ctypes
import ctypes.wintypes

from phantomlilith.errors import check_bool, raise_last_error
from phantomlilith.structs.gui import INPUT, MONITORINFOEXW, MSG, POINT, RECT, WINDOWPLACEMENT

user32 = ctypes.WinDLL("user32", use_last_error=True)

HWND = ctypes.wintypes.HWND
HDC = ctypes.wintypes.HDC
HMONITOR = ctypes.wintypes.HANDLE
BOOL = ctypes.wintypes.BOOL
DWORD = ctypes.wintypes.DWORD
UINT = ctypes.wintypes.UINT
INT = ctypes.c_int
LONG = ctypes.wintypes.LONG
LPARAM = ctypes.wintypes.LPARAM
WPARAM = ctypes.wintypes.WPARAM
LPWSTR = ctypes.wintypes.LPWSTR
LPCWSTR = ctypes.wintypes.LPCWSTR
HANDLE = ctypes.c_void_p
HHOOK = ctypes.wintypes.HHOOK
HINSTANCE = ctypes.wintypes.HINSTANCE
LRESULT = ctypes.c_ssize_t

WNDENUMPROC = ctypes.WINFUNCTYPE(BOOL, HWND, LPARAM)
MONITORENUMPROC = ctypes.WINFUNCTYPE(BOOL, HMONITOR, HDC, ctypes.POINTER(RECT), LPARAM)
HOOKPROC = ctypes.WINFUNCTYPE(LRESULT, INT, WPARAM, LPARAM)

user32.EnumWindows.argtypes = [WNDENUMPROC, LPARAM]
user32.EnumWindows.restype = BOOL

user32.EnumChildWindows.argtypes = [HWND, WNDENUMPROC, LPARAM]
user32.EnumChildWindows.restype = BOOL

user32.GetWindowThreadProcessId.argtypes = [HWND, ctypes.POINTER(DWORD)]
user32.GetWindowThreadProcessId.restype = DWORD

user32.GetWindowTextW.argtypes = [HWND, LPWSTR, INT]
user32.GetWindowTextW.restype = INT

user32.GetWindowTextLengthW.argtypes = [HWND]
user32.GetWindowTextLengthW.restype = INT

user32.GetClassNameW.argtypes = [HWND, LPWSTR, INT]
user32.GetClassNameW.restype = INT

user32.IsWindow.argtypes = [HWND]
user32.IsWindow.restype = BOOL

user32.IsWindowVisible.argtypes = [HWND]
user32.IsWindowVisible.restype = BOOL

user32.IsIconic.argtypes = [HWND]
user32.IsIconic.restype = BOOL

user32.IsZoomed.argtypes = [HWND]
user32.IsZoomed.restype = BOOL

user32.GetWindowRect.argtypes = [HWND, ctypes.POINTER(RECT)]
user32.GetWindowRect.restype = BOOL

user32.GetClientRect.argtypes = [HWND, ctypes.POINTER(RECT)]
user32.GetClientRect.restype = BOOL

user32.ClientToScreen.argtypes = [HWND, ctypes.POINTER(POINT)]
user32.ClientToScreen.restype = BOOL

user32.ScreenToClient.argtypes = [HWND, ctypes.POINTER(POINT)]
user32.ScreenToClient.restype = BOOL

user32.GetWindowPlacement.argtypes = [HWND, ctypes.POINTER(WINDOWPLACEMENT)]
user32.GetWindowPlacement.restype = BOOL

user32.GetForegroundWindow.argtypes = []
user32.GetForegroundWindow.restype = HWND

user32.SetForegroundWindow.argtypes = [HWND]
user32.SetForegroundWindow.restype = BOOL

user32.ShowWindow.argtypes = [HWND, INT]
user32.ShowWindow.restype = BOOL

user32.BringWindowToTop.argtypes = [HWND]
user32.BringWindowToTop.restype = BOOL

user32.SetFocus.argtypes = [HWND]
user32.SetFocus.restype = HWND

user32.AttachThreadInput.argtypes = [DWORD, DWORD, BOOL]
user32.AttachThreadInput.restype = BOOL

user32.GetDC.argtypes = [HWND]
user32.GetDC.restype = HDC

user32.GetWindowDC.argtypes = [HWND]
user32.GetWindowDC.restype = HDC

user32.ReleaseDC.argtypes = [HWND, HDC]
user32.ReleaseDC.restype = INT

user32.PrintWindow.argtypes = [HWND, HDC, UINT]
user32.PrintWindow.restype = BOOL

user32.GetSystemMetrics.argtypes = [INT]
user32.GetSystemMetrics.restype = INT

user32.EnumDisplayMonitors.argtypes = [HDC, ctypes.POINTER(RECT), MONITORENUMPROC, LPARAM]
user32.EnumDisplayMonitors.restype = BOOL

user32.GetMonitorInfoW.argtypes = [HMONITOR, ctypes.POINTER(MONITORINFOEXW)]
user32.GetMonitorInfoW.restype = BOOL

user32.MonitorFromWindow.argtypes = [HWND, DWORD]
user32.MonitorFromWindow.restype = HMONITOR

user32.SendInput.argtypes = [UINT, ctypes.POINTER(INPUT), INT]
user32.SendInput.restype = UINT

user32.MapVirtualKeyW.argtypes = [UINT, UINT]
user32.MapVirtualKeyW.restype = UINT

user32.VkKeyScanW.argtypes = [ctypes.wintypes.WCHAR]
user32.VkKeyScanW.restype = ctypes.c_short

user32.FindWindowW.argtypes = [LPCWSTR, LPCWSTR]
user32.FindWindowW.restype = HWND

user32.SetWindowPos.argtypes = [HWND, HWND, INT, INT, INT, INT, UINT]
user32.SetWindowPos.restype = BOOL

user32.MoveWindow.argtypes = [HWND, INT, INT, INT, INT, BOOL]
user32.MoveWindow.restype = BOOL

user32.OpenClipboard.argtypes = [HWND]
user32.OpenClipboard.restype = BOOL

user32.CloseClipboard.argtypes = []
user32.CloseClipboard.restype = BOOL

user32.EmptyClipboard.argtypes = []
user32.EmptyClipboard.restype = BOOL

user32.GetClipboardData.argtypes = [UINT]
user32.GetClipboardData.restype = HANDLE

user32.SetClipboardData.argtypes = [UINT, HANDLE]
user32.SetClipboardData.restype = HANDLE

user32.IsClipboardFormatAvailable.argtypes = [UINT]
user32.IsClipboardFormatAvailable.restype = BOOL

user32.SetWindowsHookExW.argtypes = [INT, HOOKPROC, HINSTANCE, DWORD]
user32.SetWindowsHookExW.restype = HHOOK

user32.UnhookWindowsHookEx.argtypes = [HHOOK]
user32.UnhookWindowsHookEx.restype = BOOL

user32.CallNextHookEx.argtypes = [HHOOK, INT, WPARAM, LPARAM]
user32.CallNextHookEx.restype = LRESULT

user32.GetMessageW.argtypes = [ctypes.POINTER(MSG), HWND, UINT, UINT]
user32.GetMessageW.restype = INT

user32.TranslateMessage.argtypes = [ctypes.POINTER(MSG)]
user32.TranslateMessage.restype = BOOL

user32.DispatchMessageW.argtypes = [ctypes.POINTER(MSG)]
user32.DispatchMessageW.restype = LRESULT

user32.PostThreadMessageW.argtypes = [DWORD, UINT, WPARAM, LPARAM]
user32.PostThreadMessageW.restype = BOOL

if hasattr(user32, "SetProcessDpiAwarenessContext"):
    user32.SetProcessDpiAwarenessContext.argtypes = [HANDLE]
    user32.SetProcessDpiAwarenessContext.restype = BOOL

if hasattr(user32, "SetProcessDPIAware"):
    user32.SetProcessDPIAware.argtypes = []
    user32.SetProcessDPIAware.restype = BOOL


def get_window_thread_process_id(hwnd: int) -> tuple[int, int]:
    pid = DWORD()
    tid = int(user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid)))
    return tid, int(pid.value)


def get_window_text(hwnd: int) -> str:
    length = int(user32.GetWindowTextLengthW(hwnd))
    buf = ctypes.create_unicode_buffer(length + 1)
    user32.GetWindowTextW(hwnd, buf, length + 1)
    return buf.value


def get_class_name(hwnd: int) -> str:
    buf = ctypes.create_unicode_buffer(256)
    user32.GetClassNameW(hwnd, buf, 256)
    return buf.value


def get_window_rect(hwnd: int) -> RECT:
    rect = RECT()
    check_bool(user32.GetWindowRect(hwnd, ctypes.byref(rect)), "GetWindowRect")
    return rect


def get_client_rect(hwnd: int) -> RECT:
    rect = RECT()
    check_bool(user32.GetClientRect(hwnd, ctypes.byref(rect)), "GetClientRect")
    return rect


def client_to_screen(hwnd: int, x: int, y: int) -> tuple[int, int]:
    point = POINT(int(x), int(y))
    check_bool(user32.ClientToScreen(hwnd, ctypes.byref(point)), "ClientToScreen")
    return int(point.x), int(point.y)


def get_window_placement(hwnd: int) -> WINDOWPLACEMENT:
    placement = WINDOWPLACEMENT()
    placement.length = ctypes.sizeof(WINDOWPLACEMENT)
    check_bool(user32.GetWindowPlacement(hwnd, ctypes.byref(placement)), "GetWindowPlacement")
    return placement


def send_input(inputs: list[INPUT]) -> int:
    if not inputs:
        return 0
    array_type = INPUT * len(inputs)
    packed = array_type(*inputs)
    sent = int(user32.SendInput(len(inputs), packed, ctypes.sizeof(INPUT)))
    if sent != len(inputs):
        raise_last_error("SendInput")
    return sent
