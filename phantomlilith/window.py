from __future__ import annotations

import ctypes
from dataclasses import dataclass

from phantomlilith.api import kernel32, user32
from phantomlilith.defines import (
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
    MonitorFlags,
    SetWindowPosFlags,
    ShowWindowCommands,
)
from phantomlilith.errors import DebuggerError, check_bool
from phantomlilith.structs.gui import MONITORINFOEXW, RECT

_gui_ready = False


@dataclass(frozen=True)
class Rect:
    left: int
    top: int
    right: int
    bottom: int

    @property
    def width(self) -> int:
        return int(self.right) - int(self.left)

    @property
    def height(self) -> int:
        return int(self.bottom) - int(self.top)

    def as_tuple(self) -> tuple[int, int, int, int]:
        return (self.left, self.top, self.right, self.bottom)

    def __repr__(self) -> str:
        return (
            f"Rect(left={self.left}, top={self.top}, right={self.right}, "
            f"bottom={self.bottom}, width={self.width}, height={self.height})"
        )


def rect_from_raw(raw: RECT) -> Rect:
    return Rect(int(raw.left), int(raw.top), int(raw.right), int(raw.bottom))


def ensure_gui_ready() -> None:
    global _gui_ready
    if _gui_ready:
        return
    setter = getattr(user32.user32, "SetProcessDpiAwarenessContext", None)
    enabled = False
    if setter is not None:
        enabled = bool(
            setter(ctypes.c_void_p(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2))
        )
    if not enabled:
        fallback = getattr(user32.user32, "SetProcessDPIAware", None)
        if fallback is not None:
            fallback()
    _gui_ready = True


def require_window(hwnd: int) -> int:
    ensure_gui_ready()
    handle = int(hwnd)
    if not handle or not user32.user32.IsWindow(handle):
        raise DebuggerError(f"invalid window handle: 0x{handle:X}")
    return handle


@dataclass
class WindowInfo:
    hwnd: int
    pid: int
    tid: int
    title: str
    class_name: str
    visible: bool
    minimized: bool
    maximized: bool
    window_rect: Rect
    client_rect: Rect
    client_screen_rect: Rect
    normal_rect: Rect

    def refresh(self) -> "WindowInfo":
        updated = window_from_hwnd(self.hwnd)
        self.pid = updated.pid
        self.tid = updated.tid
        self.title = updated.title
        self.class_name = updated.class_name
        self.visible = updated.visible
        self.minimized = updated.minimized
        self.maximized = updated.maximized
        self.window_rect = updated.window_rect
        self.client_rect = updated.client_rect
        self.client_screen_rect = updated.client_screen_rect
        self.normal_rect = updated.normal_rect
        return self

    def screenshot(self, **kwargs):
        from phantomlilith.capture import screenshot

        return screenshot(hwnd=self.hwnd, **kwargs)

    def activate(self) -> "WindowInfo":
        from phantomlilith.input import activate_window

        activate_window(self.hwnd)
        return self.refresh()

    def click(self, x: int, y: int, **kwargs):
        from phantomlilith.input import click

        return click(self, x, y, **kwargs)

    def double_click(self, x: int, y: int, **kwargs):
        from phantomlilith.input import double_click

        return double_click(self, x, y, **kwargs)

    def move(self, x: int, y: int, **kwargs):
        from phantomlilith.input import move

        return move(self, x, y, **kwargs)

    def drag(self, x1: int, y1: int, x2: int, y2: int, **kwargs):
        from phantomlilith.input import drag

        return drag(self, x1, y1, x2, y2, **kwargs)

    def scroll(self, x: int, y: int, **kwargs):
        from phantomlilith.input import scroll

        return scroll(self, x, y, **kwargs)

    def key(self, name, **kwargs):
        from phantomlilith.input import key

        return key(self, name, **kwargs)

    def hotkey(self, *names: str):
        from phantomlilith.input import hotkey

        return hotkey(self, *names)

    def type_text(self, text: str, **kwargs):
        from phantomlilith.input import type_text

        return type_text(self, text, **kwargs)

    def is_foreground(self) -> bool:
        handle = require_window(self.hwnd)
        return int(user32.user32.GetForegroundWindow() or 0) == handle

    def move_window(self, x: int, y: int) -> "WindowInfo":
        handle = require_window(self.hwnd)
        check_bool(
            user32.user32.SetWindowPos(
                handle,
                None,
                int(x),
                int(y),
                0,
                0,
                SetWindowPosFlags.SWP_NOSIZE | SetWindowPosFlags.SWP_NOZORDER,
            ),
            "SetWindowPos",
        )
        return self.refresh()

    def resize(self, width: int, height: int) -> "WindowInfo":
        handle = require_window(self.hwnd)
        check_bool(
            user32.user32.SetWindowPos(
                handle,
                None,
                0,
                0,
                int(width),
                int(height),
                SetWindowPosFlags.SWP_NOMOVE | SetWindowPosFlags.SWP_NOZORDER,
            ),
            "SetWindowPos",
        )
        return self.refresh()

    def wait(self, predicate=None, *, timeout: float = 5.0, interval: float = 0.05):
        from phantomlilith.clipboard import wait_until

        def check():
            self.refresh()
            if predicate is None:
                return self if self.visible else None
            return self if predicate(self) else None

        return wait_until(check, timeout=timeout, interval=interval)

    def wait_pixel_change(self, *, timeout: float = 5.0, interval: float = 0.1, client_only: bool = False):
        from phantomlilith.capture import screenshot
        from phantomlilith.clipboard import wait_until

        baseline = screenshot(hwnd=self.hwnd, client_only=client_only)

        def check():
            current = screenshot(hwnd=self.hwnd, client_only=client_only)
            return current if current.pixels != baseline.pixels else None

        return wait_until(check, timeout=timeout, interval=interval)

    def wait_region(
        self,
        x: int,
        y: int,
        width: int,
        height: int,
        expected: bytes,
        *,
        timeout: float = 5.0,
        interval: float = 0.1,
        client_only: bool = True,
    ):
        from phantomlilith.capture import screenshot
        from phantomlilith.clipboard import wait_until

        def check():
            frame = screenshot(hwnd=self.hwnd, client_only=client_only)
            return frame if frame.region_bytes(x, y, width, height) == expected else None

        return wait_until(check, timeout=timeout, interval=interval)

    def __repr__(self) -> str:
        return (
            f"WindowInfo(hwnd=0x{self.hwnd:X}, pid={self.pid}, title={self.title!r}, "
            f"rect={self.window_rect.as_tuple()})"
        )


@dataclass(frozen=True)
class MonitorInfo:
    handle: int
    index: int
    device: str
    monitor_rect: Rect
    work_rect: Rect
    primary: bool

    def screenshot(self, **kwargs):
        from phantomlilith.capture import screenshot

        return screenshot(monitor=self.index, **kwargs)

    def __repr__(self) -> str:
        return (
            f"MonitorInfo(index={self.index}, device={self.device!r}, "
            f"primary={self.primary}, rect={self.monitor_rect.as_tuple()})"
        )


def window_from_hwnd(hwnd: int) -> WindowInfo:
    handle = require_window(hwnd)
    tid, pid = user32.get_window_thread_process_id(handle)
    window_rect = rect_from_raw(user32.get_window_rect(handle))
    client_rect = rect_from_raw(user32.get_client_rect(handle))
    origin_x, origin_y = user32.client_to_screen(handle, 0, 0)
    client_screen_rect = Rect(
        origin_x,
        origin_y,
        origin_x + client_rect.width,
        origin_y + client_rect.height,
    )
    placement = user32.get_window_placement(handle)
    return WindowInfo(
        hwnd=handle,
        pid=pid,
        tid=tid,
        title=user32.get_window_text(handle),
        class_name=user32.get_class_name(handle),
        visible=bool(user32.user32.IsWindowVisible(handle)),
        minimized=bool(user32.user32.IsIconic(handle)),
        maximized=bool(user32.user32.IsZoomed(handle)),
        window_rect=window_rect,
        client_rect=client_rect,
        client_screen_rect=client_screen_rect,
        normal_rect=rect_from_raw(placement.rcNormalPosition),
    )


def _enum_hwnds(*, parent: int | None = None) -> list[int]:
    ensure_gui_ready()
    found: list[int] = []

    @user32.WNDENUMPROC
    def callback(hwnd, _lparam):
        found.append(int(hwnd))
        return True

    if parent is None:
        check_bool(user32.user32.EnumWindows(callback, 0), "EnumWindows")
    else:
        user32.user32.EnumChildWindows(int(parent), callback, 0)
    return found


def wait_until(predicate, *, timeout: float = 5.0, interval: float = 0.05):
    from phantomlilith.clipboard import wait_until as _wait_until

    return _wait_until(predicate, timeout=timeout, interval=interval)


def find_window(
    title: str | None = None,
    class_name: str | None = None,
    pid: int | None = None,
    *,
    visible_only: bool = True,
    include_children: bool = False,
) -> WindowInfo:
    if title is None and class_name is None and pid is None:
        raise DebuggerError("find_window requires title, class_name, or pid")
    matches = []
    for window in list_windows(pid=pid, visible_only=visible_only, include_children=include_children):
        if title is not None and title.lower() not in window.title.lower():
            continue
        if class_name is not None and window.class_name.lower() != class_name.lower():
            continue
        matches.append(window)
    if not matches:
        raise DebuggerError("window not found")
    return matches[0]


def wait_window(
    title: str | None = None,
    class_name: str | None = None,
    pid: int | None = None,
    *,
    timeout: float = 5.0,
    interval: float = 0.05,
    visible_only: bool = True,
) -> WindowInfo:
    from phantomlilith.clipboard import wait_until

    def check():
        try:
            return find_window(
                title=title,
                class_name=class_name,
                pid=pid,
                visible_only=visible_only,
            )
        except DebuggerError:
            return None

    return wait_until(check, timeout=timeout, interval=interval)


def list_windows(
    pid: int | None = None,
    *,
    visible_only: bool = True,
    include_children: bool = False,
) -> list[WindowInfo]:
    handles = _enum_hwnds()
    if include_children:
        children: list[int] = []
        for hwnd in list(handles):
            children.extend(_enum_hwnds(parent=hwnd))
        handles.extend(children)
    windows: list[WindowInfo] = []
    seen: set[int] = set()
    for hwnd in handles:
        if hwnd in seen:
            continue
        seen.add(hwnd)
        try:
            info = window_from_hwnd(hwnd)
        except Exception:
            continue
        if pid is not None and info.pid != int(pid):
            continue
        if visible_only and not info.visible:
            continue
        windows.append(info)
    return windows


def list_monitors() -> list[MonitorInfo]:
    ensure_gui_ready()
    handles: list[int] = []

    @user32.MONITORENUMPROC
    def callback(hmonitor, _hdc, _rect, _lparam):
        handles.append(int(hmonitor))
        return True

    check_bool(
        user32.user32.EnumDisplayMonitors(None, None, callback, 0),
        "EnumDisplayMonitors",
    )
    monitors: list[MonitorInfo] = []
    for index, handle in enumerate(handles):
        info = MONITORINFOEXW()
        info.cbSize = ctypes.sizeof(MONITORINFOEXW)
        check_bool(
            user32.user32.GetMonitorInfoW(handle, ctypes.byref(info)),
            "GetMonitorInfoW",
        )
        monitors.append(
            MonitorInfo(
                handle=handle,
                index=index,
                device=str(info.szDevice),
                monitor_rect=rect_from_raw(info.rcMonitor),
                work_rect=rect_from_raw(info.rcWork),
                primary=bool(info.dwFlags & MonitorFlags.MONITORINFOF_PRIMARY),
            )
        )
    monitors.sort(key=lambda item: (not item.primary, item.monitor_rect.left, item.monitor_rect.top))
    return [
        MonitorInfo(
            handle=item.handle,
            index=index,
            device=item.device,
            monitor_rect=item.monitor_rect,
            work_rect=item.work_rect,
            primary=item.primary,
        )
        for index, item in enumerate(monitors)
    ]


def monitor_from_window(hwnd: int) -> MonitorInfo:
    handle = require_window(hwnd)
    monitor_handle = int(
        user32.user32.MonitorFromWindow(handle, MonitorFlags.MONITOR_DEFAULTTONEAREST) or 0
    )
    for monitor in list_monitors():
        if monitor.handle == monitor_handle:
            return monitor
    raise DebuggerError(f"monitor not found for window 0x{handle:X}")


def restore_window(hwnd: int) -> None:
    handle = require_window(hwnd)
    if user32.user32.IsIconic(handle):
        user32.user32.ShowWindow(handle, ShowWindowCommands.SW_RESTORE)


def current_thread_id() -> int:
    return int(kernel32.kernel32.GetCurrentThreadId())
