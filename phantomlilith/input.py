from __future__ import annotations

import time
from typing import Union

from phantomlilith.api import user32
from phantomlilith.defines import (
    INPUT_EXTRA_INFO,
    InputTypes,
    KeyEventFlags,
    MouseEventFlags,
    ShowWindowCommands,
    SystemMetrics,
    VirtualKeys,
    WHEEL_DELTA,
)
from phantomlilith.errors import DebuggerError
from phantomlilith.structs.gui import INPUT
from phantomlilith.window import WindowInfo, current_thread_id, require_window, window_from_hwnd

WindowLike = Union[WindowInfo, int]

_KEY_ALIASES = {
    "backspace": "VK_BACK",
    "back": "VK_BACK",
    "tab": "VK_TAB",
    "enter": "VK_RETURN",
    "return": "VK_RETURN",
    "shift": "VK_SHIFT",
    "ctrl": "VK_CONTROL",
    "control": "VK_CONTROL",
    "alt": "VK_MENU",
    "menu": "VK_MENU",
    "pause": "VK_PAUSE",
    "capslock": "VK_CAPITAL",
    "caps": "VK_CAPITAL",
    "esc": "VK_ESCAPE",
    "escape": "VK_ESCAPE",
    "space": "VK_SPACE",
    "pageup": "VK_PRIOR",
    "pgup": "VK_PRIOR",
    "pagedown": "VK_NEXT",
    "pgdn": "VK_NEXT",
    "end": "VK_END",
    "home": "VK_HOME",
    "left": "VK_LEFT",
    "up": "VK_UP",
    "right": "VK_RIGHT",
    "down": "VK_DOWN",
    "printscreen": "VK_SNAPSHOT",
    "insert": "VK_INSERT",
    "ins": "VK_INSERT",
    "delete": "VK_DELETE",
    "del": "VK_DELETE",
    "win": "VK_LWIN",
    "lwin": "VK_LWIN",
    "rwin": "VK_RWIN",
    "lshift": "VK_LSHIFT",
    "rshift": "VK_RSHIFT",
    "lctrl": "VK_LCONTROL",
    "rctrl": "VK_RCONTROL",
    "lalt": "VK_LMENU",
    "ralt": "VK_RMENU",
}

_BUTTONS = {
    "left": (MouseEventFlags.MOUSEEVENTF_LEFTDOWN, MouseEventFlags.MOUSEEVENTF_LEFTUP),
    "right": (MouseEventFlags.MOUSEEVENTF_RIGHTDOWN, MouseEventFlags.MOUSEEVENTF_RIGHTUP),
    "middle": (MouseEventFlags.MOUSEEVENTF_MIDDLEDOWN, MouseEventFlags.MOUSEEVENTF_MIDDLEUP),
}

_EXTENDED_KEYS = {
    VirtualKeys.VK_INSERT,
    VirtualKeys.VK_DELETE,
    VirtualKeys.VK_HOME,
    VirtualKeys.VK_END,
    VirtualKeys.VK_PRIOR,
    VirtualKeys.VK_NEXT,
    VirtualKeys.VK_LEFT,
    VirtualKeys.VK_UP,
    VirtualKeys.VK_RIGHT,
    VirtualKeys.VK_DOWN,
    VirtualKeys.VK_RCONTROL,
    VirtualKeys.VK_RMENU,
    VirtualKeys.VK_LWIN,
    VirtualKeys.VK_RWIN,
}


def _hwnd_of(target: WindowLike | None) -> int | None:
    if target is None:
        return None
    if isinstance(target, WindowInfo):
        return require_window(target.hwnd)
    return require_window(int(target))


def resolve_vk(name: str | int) -> int:
    if isinstance(name, int):
        return int(name)
    text = str(name).strip()
    if not text:
        raise DebuggerError("empty key name")
    if text.lower().startswith("0x") or text.isdigit():
        return int(text, 0)
    lowered = text.lower()
    alias = _KEY_ALIASES.get(lowered)
    if alias:
        return int(getattr(VirtualKeys, alias))
    if len(text) == 1:
        char = text.upper()
        if "A" <= char <= "Z" or "0" <= char <= "9":
            return ord(char)
    vk_name = text.upper()
    if not vk_name.startswith("VK_"):
        vk_name = f"VK_{vk_name}"
    if hasattr(VirtualKeys, vk_name):
        return int(getattr(VirtualKeys, vk_name))
    if lowered.startswith("f") and lowered[1:].isdigit():
        index = int(lowered[1:])
        if 1 <= index <= 12:
            return int(getattr(VirtualKeys, f"VK_F{index}"))
    if lowered.startswith("numpad") and lowered[6:].isdigit():
        index = int(lowered[6:])
        if 0 <= index <= 9:
            return int(getattr(VirtualKeys, f"VK_NUMPAD{index}"))
    raise DebuggerError(f"unknown key: {name}")


def _mouse_input(flags: int, *, dx: int = 0, dy: int = 0, data: int = 0) -> INPUT:
    event = INPUT()
    event.type = InputTypes.INPUT_MOUSE
    event.union.mi.dx = int(dx)
    event.union.mi.dy = int(dy)
    event.union.mi.mouseData = int(data) & 0xFFFFFFFF
    event.union.mi.dwFlags = int(flags)
    event.union.mi.time = 0
    event.union.mi.dwExtraInfo = INPUT_EXTRA_INFO
    return event


def _key_input(vk: int, *, scan: int = 0, flags: int = 0) -> INPUT:
    event = INPUT()
    event.type = InputTypes.INPUT_KEYBOARD
    event.union.ki.wVk = int(vk)
    event.union.ki.wScan = int(scan)
    event.union.ki.dwFlags = int(flags)
    event.union.ki.time = 0
    event.union.ki.dwExtraInfo = INPUT_EXTRA_INFO
    return event


def _virtual_screen() -> tuple[int, int, int, int]:
    left = int(user32.user32.GetSystemMetrics(SystemMetrics.SM_XVIRTUALSCREEN))
    top = int(user32.user32.GetSystemMetrics(SystemMetrics.SM_YVIRTUALSCREEN))
    width = int(user32.user32.GetSystemMetrics(SystemMetrics.SM_CXVIRTUALSCREEN))
    height = int(user32.user32.GetSystemMetrics(SystemMetrics.SM_CYVIRTUALSCREEN))
    if width <= 1 or height <= 1:
        width = max(int(user32.user32.GetSystemMetrics(SystemMetrics.SM_CXSCREEN)), 2)
        height = max(int(user32.user32.GetSystemMetrics(SystemMetrics.SM_CYSCREEN)), 2)
        left = 0
        top = 0
    return left, top, width, height


def _absolute_coords(screen_x: int, screen_y: int) -> tuple[int, int]:
    left, top, width, height = _virtual_screen()
    nx = int(round((int(screen_x) - left) * 65535 / (width - 1)))
    ny = int(round((int(screen_y) - top) * 65535 / (height - 1)))
    return max(0, min(65535, nx)), max(0, min(65535, ny))


def _to_screen(hwnd: int | None, x: int, y: int, *, screen: bool) -> tuple[int, int]:
    if screen or hwnd is None:
        return int(x), int(y)
    return user32.client_to_screen(hwnd, int(x), int(y))


def activate_window(hwnd: int) -> None:
    handle = require_window(hwnd)
    foreground = int(user32.user32.GetForegroundWindow() or 0)
    if foreground == handle and not user32.user32.IsIconic(handle):
        return
    if user32.user32.IsIconic(handle):
        user32.user32.ShowWindow(handle, ShowWindowCommands.SW_RESTORE)
    else:
        user32.user32.ShowWindow(handle, ShowWindowCommands.SW_SHOW)
    if user32.user32.SetForegroundWindow(handle):
        user32.user32.SetFocus(handle)
        return
    foreground = int(user32.user32.GetForegroundWindow() or 0)
    current_tid = current_thread_id()
    foreground_tid = 0
    if foreground:
        foreground_tid, _pid = user32.get_window_thread_process_id(foreground)
    target_tid, _target_pid = user32.get_window_thread_process_id(handle)
    attached_fg = False
    attached_target = False
    try:
        if foreground_tid and foreground_tid != current_tid:
            attached_fg = bool(user32.user32.AttachThreadInput(current_tid, foreground_tid, True))
        if target_tid and target_tid != current_tid:
            attached_target = bool(user32.user32.AttachThreadInput(current_tid, target_tid, True))
        user32.user32.BringWindowToTop(handle)
        user32.user32.SetForegroundWindow(handle)
        user32.user32.SetFocus(handle)
    finally:
        if attached_target:
            user32.user32.AttachThreadInput(current_tid, target_tid, False)
        if attached_fg:
            user32.user32.AttachThreadInput(current_tid, foreground_tid, False)
    time.sleep(0.02)


def _checkpoint() -> None:
    from phantomlilith.input_guard import wait_if_paused

    wait_if_paused()


def _prepare(target: WindowLike | None, *, activate: bool) -> int | None:
    _checkpoint()
    hwnd = _hwnd_of(target)
    if hwnd is not None and activate:
        activate_window(hwnd)
    return hwnd


def move(
    target: WindowLike | None,
    x: int,
    y: int,
    *,
    screen: bool = False,
    activate: bool = True,
) -> tuple[int, int]:
    hwnd = _prepare(target, activate=activate and target is not None)
    screen_x, screen_y = _to_screen(hwnd, x, y, screen=screen)
    abs_x, abs_y = _absolute_coords(screen_x, screen_y)
    flags = (
        MouseEventFlags.MOUSEEVENTF_MOVE
        | MouseEventFlags.MOUSEEVENTF_ABSOLUTE
        | MouseEventFlags.MOUSEEVENTF_VIRTUALDESK
    )
    user32.send_input([_mouse_input(flags, dx=abs_x, dy=abs_y)])
    return screen_x, screen_y


def click(
    target: WindowLike | None,
    x: int,
    y: int,
    *,
    button: str = "left",
    clicks: int = 1,
    screen: bool = False,
    activate: bool = True,
    interval: float = 0.03,
) -> tuple[int, int]:
    if button not in _BUTTONS:
        raise DebuggerError(f"unknown mouse button: {button}")
    down, up = _BUTTONS[button]
    coords = move(target, x, y, screen=screen, activate=activate)
    events: list[INPUT] = []
    for _ in range(max(int(clicks), 1)):
        events.append(_mouse_input(down))
        events.append(_mouse_input(up))
    user32.send_input(events)
    if interval:
        time.sleep(interval)
    return coords


def double_click(
    target: WindowLike | None,
    x: int,
    y: int,
    **kwargs,
) -> tuple[int, int]:
    kwargs["clicks"] = 2
    return click(target, x, y, **kwargs)


def drag(
    target: WindowLike | None,
    x1: int,
    y1: int,
    x2: int,
    y2: int,
    *,
    button: str = "left",
    screen: bool = False,
    activate: bool = True,
    steps: int = 8,
) -> None:
    if button not in _BUTTONS:
        raise DebuggerError(f"unknown mouse button: {button}")
    down, up = _BUTTONS[button]
    move(target, x1, y1, screen=screen, activate=activate)
    user32.send_input([_mouse_input(down)])
    count = max(int(steps), 1)
    for index in range(1, count + 1):
        x = int(x1 + (x2 - x1) * index / count)
        y = int(y1 + (y2 - y1) * index / count)
        move(target, x, y, screen=screen, activate=False)
        time.sleep(0.01)
    user32.send_input([_mouse_input(up)])


def scroll(
    target: WindowLike | None,
    x: int,
    y: int,
    *,
    delta: int = WHEEL_DELTA,
    screen: bool = False,
    activate: bool = True,
) -> None:
    move(target, x, y, screen=screen, activate=activate)
    user32.send_input([_mouse_input(MouseEventFlags.MOUSEEVENTF_WHEEL, data=int(delta))])


def _send_vk(vk: int, *, down: bool = True, up: bool = True) -> None:
    scan = int(user32.user32.MapVirtualKeyW(int(vk), 0))
    flags = KeyEventFlags.KEYEVENTF_EXTENDEDKEY if vk in _EXTENDED_KEYS else 0
    events: list[INPUT] = []
    if down:
        events.append(_key_input(vk, scan=scan, flags=flags))
    if up:
        events.append(_key_input(vk, scan=scan, flags=flags | KeyEventFlags.KEYEVENTF_KEYUP))
    if events:
        user32.send_input(events)


def key(
    target: WindowLike | None,
    name: str | int,
    *,
    down: bool = True,
    up: bool = True,
    activate: bool = True,
) -> None:
    _prepare(target, activate=activate and target is not None)
    _send_vk(resolve_vk(name), down=down, up=up)


def hotkey(target: WindowLike | None, *names: str | int, activate: bool = True) -> None:
    if not names:
        raise DebuggerError("hotkey requires at least one key")
    _prepare(target, activate=activate and target is not None)
    vks = [resolve_vk(name) for name in names]
    for vk in vks:
        _send_vk(vk, down=True, up=False)
    for vk in reversed(vks):
        _send_vk(vk, down=False, up=True)


def type_text(
    target: WindowLike | None,
    text: str,
    *,
    activate: bool = True,
    interval: float = 0.005,
) -> None:
    _prepare(target, activate=activate and target is not None)
    for char in text:
        if char == "\n":
            _send_vk(VirtualKeys.VK_RETURN)
        elif char == "\t":
            _send_vk(VirtualKeys.VK_TAB)
        elif char == "\b":
            _send_vk(VirtualKeys.VK_BACK)
        elif char == "\r":
            continue
        else:
            events = [
                _key_input(0, scan=ord(char), flags=KeyEventFlags.KEYEVENTF_UNICODE),
                _key_input(
                    0,
                    scan=ord(char),
                    flags=KeyEventFlags.KEYEVENTF_UNICODE | KeyEventFlags.KEYEVENTF_KEYUP,
                ),
            ]
            user32.send_input(events)
        if interval:
            time.sleep(interval)
        _checkpoint()


def window_info(target: WindowLike) -> WindowInfo:
    if isinstance(target, WindowInfo):
        return target.refresh()
    return window_from_hwnd(int(target))
