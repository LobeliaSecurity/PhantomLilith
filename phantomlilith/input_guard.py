from __future__ import annotations

import asyncio
import ctypes
import ctypes.wintypes
import inspect
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from phantomlilith.api import kernel32, user32
from phantomlilith.defines import (
    INPUT_EXTRA_INFO,
    HookIds,
    LowLevelHookFlags,
    WindowMessages,
)
from phantomlilith.errors import DebuggerError, Win32Error
from phantomlilith.structs.gui import KBDLLHOOKSTRUCT, MSG, MSLLHOOKSTRUCT
from phantomlilith.window import ensure_gui_ready

PauseHandler = Callable[..., object]
ResumePredicate = Callable[..., object]

_KEYBOARD_DOWN = {
    WindowMessages.WM_KEYDOWN,
    WindowMessages.WM_SYSKEYDOWN,
}
_MOUSE_MOVE = {
    WindowMessages.WM_MOUSEMOVE,
    WindowMessages.WM_NCMOUSEMOVE,
}
_MOUSE_BUTTON = {
    WindowMessages.WM_LBUTTONDOWN: "left",
    WindowMessages.WM_RBUTTONDOWN: "right",
    WindowMessages.WM_MBUTTONDOWN: "middle",
    WindowMessages.WM_XBUTTONDOWN: "x",
    WindowMessages.WM_NCLBUTTONDOWN: "left",
    WindowMessages.WM_NCRBUTTONDOWN: "right",
    WindowMessages.WM_NCMBUTTONDOWN: "middle",
}
_MOUSE_WHEEL = {
    WindowMessages.WM_MOUSEWHEEL,
    WindowMessages.WM_MOUSEHWHEEL,
}


# Small moves add up until the mouse has rested this long, so jitter is forgotten.
_MOUSE_REST_SECONDS = 1.0


@dataclass(frozen=True)
class UserInputEvent:
    kind: str
    action: str
    timestamp: float
    extra: dict = field(default_factory=dict)

    def __repr__(self) -> str:
        return (
            f"UserInputEvent(kind={self.kind!r}, action={self.action!r}, "
            f"timestamp={self.timestamp:.3f})"
        )


class ResumeGate:
    """Promise-like handle for one pause cycle."""

    def __init__(self, guard: "InputGuard", event: UserInputEvent) -> None:
        self._guard = guard
        self.event = event
        self._resumed = threading.Event()
        self._callbacks: list[Callable[["ResumeGate"], object]] = []
        self._lock = threading.Lock()

    @property
    def paused(self) -> bool:
        return not self._resumed.is_set()

    def resume(self) -> None:
        callbacks: list[Callable[["ResumeGate"], object]] = []
        with self._lock:
            if self._resumed.is_set():
                return
            self._resumed.set()
            callbacks = list(self._callbacks)
            self._callbacks.clear()
        self._guard._on_gate_resumed(self)
        for callback in callbacks:
            callback(self)

    def wait(self, timeout: float | None = None) -> "ResumeGate":
        if not self._resumed.wait(timeout):
            raise DebuggerError("resume wait timed out")
        return self

    async def wait_async(self, timeout: float | None = None) -> "ResumeGate":
        return await asyncio.to_thread(self.wait, timeout)

    def then(self, callback: Callable[["ResumeGate"], object]) -> "ResumeGate":
        run_now = False
        with self._lock:
            if self._resumed.is_set():
                run_now = True
            else:
                self._callbacks.append(callback)
        if run_now:
            callback(self)
        return self

    def __repr__(self) -> str:
        state = "paused" if self.paused else "resumed"
        return f"ResumeGate(state={state!r}, event={self.event!r})"


class InputGuard:
    def __init__(
        self,
        *,
        on_pause: PauseHandler | None = None,
        on_resume: PauseHandler | None = None,
        resume_when: ResumePredicate | None = None,
        resume_interval: float = 0.1,
        watch_keyboard: bool = True,
        watch_mouse_buttons: bool = True,
        watch_mouse_wheel: bool = True,
        watch_mouse_move: bool = True,
        mouse_move_threshold: int = 16,
    ) -> None:
        self.on_pause = on_pause
        self.on_resume = on_resume
        self.resume_when = resume_when
        self.resume_interval = max(float(resume_interval), 0.01)
        self.watch_keyboard = bool(watch_keyboard)
        self.watch_mouse_buttons = bool(watch_mouse_buttons)
        self.watch_mouse_wheel = bool(watch_mouse_wheel)
        self.watch_mouse_move = bool(watch_mouse_move)
        self.mouse_move_threshold = max(int(mouse_move_threshold), 1)
        self.last_event: UserInputEvent | None = None
        self._gate: ResumeGate | None = None
        self._paused = threading.Event()
        self._pause_requested = threading.Event()
        self._stop = threading.Event()
        self._ready = threading.Event()
        self._handler_error: BaseException | None = None
        self._lock = threading.Lock()
        self._hook_thread: threading.Thread | None = None
        self._pause_thread: threading.Thread | None = None
        self._hook_tid = 0
        self._keyboard_hook = 0
        self._mouse_hook = 0
        self._keyboard_proc = None
        self._mouse_proc = None
        self._last_mouse: tuple[int, int] | None = None
        self._last_move_time = 0.0
        self._started = False

    @property
    def paused(self) -> bool:
        return self._paused.is_set()

    @property
    def gate(self) -> ResumeGate | None:
        return self._gate

    def start(self) -> "InputGuard":
        ensure_gui_ready()
        with self._lock:
            if self._started:
                return self
            current = active_guard()
            if current is not None and current is not self:
                raise DebuggerError("another InputGuard is already active")
            self._stop.clear()
            self._ready.clear()
            self._handler_error = None
            # Known from the start, so that the first move already counts.
            self._last_mouse = _cursor_position()
            self._last_move_time = 0.0
            self._hook_thread = threading.Thread(
                target=self._hook_loop,
                name="PhantomLilithInputGuardHook",
                daemon=True,
            )
            self._pause_thread = threading.Thread(
                target=self._pause_loop,
                name="PhantomLilithInputGuardPause",
                daemon=True,
            )
            self._hook_thread.start()
            self._pause_thread.start()
        if not self._ready.wait(2.0):
            self.stop()
            raise DebuggerError("input guard hook thread did not start")
        if self._handler_error is not None:
            error = self._handler_error
            self.stop()
            raise error
        _set_active_guard(self)
        self._started = True
        return self

    def stop(self) -> None:
        self._stop.set()
        self._pause_requested.set()
        if self._gate is not None and self._gate.paused:
            self._gate.resume()
        hook_tid = self._hook_tid
        if hook_tid:
            user32.user32.PostThreadMessageW(hook_tid, WindowMessages.WM_QUIT, 0, 0)
        if self._hook_thread is not None and self._hook_thread.is_alive():
            self._hook_thread.join(timeout=2.0)
        if self._pause_thread is not None and self._pause_thread.is_alive():
            self._pause_thread.join(timeout=2.0)
        self._unhook()
        if active_guard() is self:
            _set_active_guard(None)
        self._started = False
        self._paused.clear()
        self._hook_thread = None
        self._pause_thread = None
        self._hook_tid = 0

    def pause(self, event: UserInputEvent | None = None) -> ResumeGate:
        pause_event = event or UserInputEvent(
            kind="manual",
            action="pause",
            timestamp=time.time(),
        )
        return self._begin_pause(pause_event)

    def resume(self) -> None:
        gate = self._gate
        if gate is not None:
            gate.resume()

    def wait_for_pause(self, timeout: float | None = None) -> ResumeGate:
        deadline = None if timeout is None else time.monotonic() + float(timeout)
        while True:
            self._raise_handler_error()
            gate = self._gate
            if gate is not None and gate.paused:
                return gate
            remaining = None if deadline is None else deadline - time.monotonic()
            if remaining is not None and remaining <= 0:
                raise DebuggerError("wait_for_pause timed out")
            self._paused.wait(0.05 if remaining is None else min(0.05, remaining))

    async def wait_for_pause_async(self, timeout: float | None = None) -> ResumeGate:
        return await asyncio.to_thread(self.wait_for_pause, timeout)

    def wait_if_paused(self, timeout: float | None = None) -> ResumeGate | None:
        self._raise_handler_error()
        if _handling_pause():
            return self._gate
        gate = self._gate
        if gate is None or not gate.paused:
            return None
        gate.wait(timeout)
        self._raise_handler_error()
        return gate

    def wait_until_resumed(self, timeout: float | None = None) -> ResumeGate | None:
        return self.wait_if_paused(timeout)

    def __enter__(self) -> "InputGuard":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()

    def _begin_pause(self, event: UserInputEvent) -> ResumeGate:
        with self._lock:
            if self._gate is not None and self._gate.paused:
                return self._gate
            gate = ResumeGate(self, event)
            self._gate = gate
            self.last_event = event
            self._paused.set()
            self._pause_requested.set()
            return gate

    def _on_gate_resumed(self, gate: ResumeGate) -> None:
        if self._gate is gate:
            self._paused.clear()

    def _raise_handler_error(self) -> None:
        error = self._handler_error
        if error is not None:
            raise error

    def _hook_loop(self) -> None:
        self._hook_tid = int(kernel32.kernel32.GetCurrentThreadId())
        try:
            self._install_hooks()
            self._ready.set()
            message = MSG()
            while not self._stop.is_set():
                result = int(user32.user32.GetMessageW(ctypes.byref(message), None, 0, 0))
                if result == 0 or result == -1:
                    break
                user32.user32.TranslateMessage(ctypes.byref(message))
                user32.user32.DispatchMessageW(ctypes.byref(message))
        except Exception as exc:
            self._handler_error = exc
            self._ready.set()
        finally:
            self._unhook()

    def _pause_loop(self) -> None:
        while not self._stop.is_set():
            triggered = self._pause_requested.wait(0.05)
            if self._stop.is_set():
                break
            if not triggered:
                continue
            self._pause_requested.clear()
            gate = self._gate
            if gate is None or not gate.paused:
                continue
            _set_handling_pause(True)
            try:
                if self.on_pause is not None:
                    _invoke(self.on_pause, gate.event, gate)
                if gate.paused and self.resume_when is not None:
                    while not self._stop.is_set() and gate.paused:
                        if _invoke(self.resume_when, gate.event, gate):
                            gate.resume()
                            break
                        time.sleep(self.resume_interval)
                if not gate.paused and self.on_resume is not None:
                    _invoke(self.on_resume, gate.event, gate)
                elif gate.paused:
                    gate.wait()
                    if self.on_resume is not None and not self._stop.is_set():
                        _invoke(self.on_resume, gate.event, gate)
            except Exception as exc:
                self._handler_error = exc
            finally:
                _set_handling_pause(False)

    def _install_hooks(self) -> None:
        module = kernel32.kernel32.GetModuleHandleW(None)
        self._keyboard_proc = user32.HOOKPROC(self._keyboard_hook_proc)
        self._mouse_proc = user32.HOOKPROC(self._mouse_hook_proc)
        if self.watch_keyboard:
            keyboard_hook = user32.user32.SetWindowsHookExW(
                HookIds.WH_KEYBOARD_LL,
                self._keyboard_proc,
                module,
                0,
            )
            if not keyboard_hook:
                raise Win32Error.from_last_error("SetWindowsHookExW")
            self._keyboard_hook = int(keyboard_hook)
        if self.watch_mouse_buttons or self.watch_mouse_wheel or self.watch_mouse_move:
            mouse_hook = user32.user32.SetWindowsHookExW(
                HookIds.WH_MOUSE_LL,
                self._mouse_proc,
                module,
                0,
            )
            if not mouse_hook:
                raise Win32Error.from_last_error("SetWindowsHookExW")
            self._mouse_hook = int(mouse_hook)

    def _unhook(self) -> None:
        if self._keyboard_hook:
            user32.user32.UnhookWindowsHookEx(self._keyboard_hook)
            self._keyboard_hook = 0
        if self._mouse_hook:
            user32.user32.UnhookWindowsHookEx(self._mouse_hook)
            self._mouse_hook = 0

    def _keyboard_hook_proc(self, ncode, wparam, lparam):
        try:
            if int(ncode) >= 0 and int(wparam) in _KEYBOARD_DOWN:
                info = ctypes.cast(lparam, ctypes.POINTER(KBDLLHOOKSTRUCT)).contents
                if self.watch_keyboard and not _keyboard_injected(info):
                    self._begin_pause(
                        UserInputEvent(
                            kind="keyboard",
                            action="key",
                            timestamp=time.time(),
                        )
                    )
        except Exception:
            pass
        return user32.user32.CallNextHookEx(self._keyboard_hook, ncode, wparam, lparam)

    def _mouse_hook_proc(self, ncode, wparam, lparam):
        try:
            if int(ncode) >= 0:
                info = ctypes.cast(lparam, ctypes.POINTER(MSLLHOOKSTRUCT)).contents
                message = int(wparam)
                point = (int(info.pt.x), int(info.pt.y))
                injected = _mouse_injected(info)
                if injected:
                    self._last_mouse = point
                elif message in _MOUSE_MOVE and self.watch_mouse_move:
                    now = time.monotonic()
                    rested = now - self._last_move_time > _MOUSE_REST_SECONDS
                    self._last_move_time = now
                    if self._mouse_moved_enough(point):
                        self._last_mouse = point
                        self._begin_pause(
                            UserInputEvent(
                                kind="mouse",
                                action="move",
                                timestamp=time.time(),
                            )
                        )
                    elif rested or self._last_mouse is None:
                        self._last_mouse = point
                elif message in _MOUSE_BUTTON and self.watch_mouse_buttons:
                    self._last_mouse = point
                    self._begin_pause(
                        UserInputEvent(
                            kind="mouse",
                            action="button",
                            timestamp=time.time(),
                            extra={"button": _MOUSE_BUTTON[message]},
                        )
                    )
                elif message in _MOUSE_WHEEL and self.watch_mouse_wheel:
                    self._last_mouse = point
                    self._begin_pause(
                        UserInputEvent(
                            kind="mouse",
                            action="wheel",
                            timestamp=time.time(),
                        )
                    )
                else:
                    self._last_mouse = point
        except Exception:
            pass
        return user32.user32.CallNextHookEx(self._mouse_hook, ncode, wparam, lparam)

    def _mouse_moved_enough(self, point: tuple[int, int]) -> bool:
        previous = self._last_mouse
        if previous is None:
            return False
        dx = abs(point[0] - previous[0])
        dy = abs(point[1] - previous[1])
        return dx >= self.mouse_move_threshold or dy >= self.mouse_move_threshold


def _cursor_position() -> tuple[int, int] | None:
    point = ctypes.wintypes.POINT()
    if not ctypes.windll.user32.GetCursorPos(ctypes.byref(point)):
        return None
    return point.x, point.y


_active_guard: InputGuard | None = None
_active_lock = threading.Lock()
_pause_tls = threading.local()


def active_guard() -> InputGuard | None:
    with _active_lock:
        return _active_guard


def _set_active_guard(guard: InputGuard | None) -> None:
    global _active_guard
    with _active_lock:
        _active_guard = guard


def _handling_pause() -> bool:
    return bool(getattr(_pause_tls, "active", False))


def _set_handling_pause(active: bool) -> None:
    _pause_tls.active = bool(active)


def wait_if_paused(timeout: float | None = None) -> ResumeGate | None:
    guard = active_guard()
    if guard is None:
        return None
    return guard.wait_if_paused(timeout)


def pause_on_user_input(**kwargs) -> InputGuard:
    return InputGuard(**kwargs)


def _keyboard_injected(info: KBDLLHOOKSTRUCT) -> bool:
    flags = int(info.flags)
    extra = int(info.dwExtraInfo)
    return bool(
        flags & LowLevelHookFlags.LLKHF_INJECTED
        or flags & LowLevelHookFlags.LLKHF_LOWER_IL_INJECTED
        or extra == INPUT_EXTRA_INFO
    )


def _mouse_injected(info: MSLLHOOKSTRUCT) -> bool:
    flags = int(info.flags)
    extra = int(info.dwExtraInfo)
    return bool(
        flags & LowLevelHookFlags.LLMHF_INJECTED
        or flags & LowLevelHookFlags.LLMHF_LOWER_IL_INJECTED
        or extra == INPUT_EXTRA_INFO
    )


def _invoke(callback: Callable[..., object], event: UserInputEvent, gate: ResumeGate):
    try:
        signature = inspect.signature(callback)
        params = [
            param
            for param in signature.parameters.values()
            if param.kind
            in (
                inspect.Parameter.POSITIONAL_ONLY,
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
            )
        ]
        has_varargs = any(
            param.kind == inspect.Parameter.VAR_POSITIONAL
            for param in signature.parameters.values()
        )
    except (TypeError, ValueError):
        return callback(event, gate)
    if has_varargs or len(params) >= 2:
        return callback(event, gate)
    if len(params) == 1:
        return callback(event)
    return callback()
