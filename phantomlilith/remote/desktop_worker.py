"""Screen, input, and clipboard access for the logged-on desktop."""

from __future__ import annotations

import asyncio
import ctypes
import struct
import time
import uuid
import zlib
from collections import OrderedDict
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from phantomlilith import clipboard
from phantomlilith import input as desktop_input
from phantomlilith.api import user32
from phantomlilith.capture import CaptureSession, Frame
from phantomlilith.errors import DebuggerError, PhantomLilithError
from phantomlilith.input_guard import InputGuard
from phantomlilith.remote.config import AgentPolicy
from phantomlilith.remote.protocol import RemoteError
from phantomlilith.window import list_monitors, list_windows

FRAME_SECONDS = 30.0
MAX_FRAMES = 32
MAX_LEASE_SECONDS = 60
MAX_ACTIONS = 20
MAX_TEXT = 2000
MAX_CLIPBOARD = 256 * 1024
HUMAN_QUIET_SECONDS = 10.0
_BUTTON_KEYS = {"left": 0x01, "right": 0x02, "middle": 0x04}


class InputStopped(PhantomLilithError):
    """Input was interrupted by a person or by the end of the lease."""


def encode_png(frame: Frame, factor: int = 1) -> tuple[bytes, int, int]:
    """Encode BGRA pixels as RGB, keeping every ``factor``-th pixel."""
    source = memoryview(frame.pixels)[: frame.width * frame.height * 4].cast("I")
    rows = []
    width = (frame.width + factor - 1) // factor
    for top in range(0, frame.height, factor):
        start = top * frame.width
        line = source[start : start + frame.width : factor].tobytes()
        rgb = bytearray(width * 3)
        rgb[0::3], rgb[1::3], rgb[2::3] = line[2::4], line[1::4], line[0::4]
        rows.append(b"\0" + rgb)

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data))

    header = struct.pack(">IIBBBBB", width, len(rows), 8, 2, 0, 0, 0)
    body = zlib.compress(b"".join(rows), 3)
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", body) + chunk(b"IEND", b"")
    return png, width, len(rows)


class _LASTINPUTINFO(ctypes.Structure):
    _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]


def _idle_seconds() -> float:
    info = _LASTINPUTINFO(ctypes.sizeof(_LASTINPUTINFO), 0)
    if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(info)):
        return 0.0
    now = ctypes.windll.kernel32.GetTickCount() & 0xFFFFFFFF
    return ((now - info.dwTime) & 0xFFFFFFFF) / 1000


class _Guard(InputGuard):
    """Raise instead of waiting, so stale input never continues after a pause."""

    check: Callable[[], None] | None = None

    def wait_if_paused(self, timeout: float | None = None):
        self._raise_handler_error()
        if self.paused:
            raise InputStopped("paused")
        if self.check is not None:
            self.check()
        return None


class WindowsDriver:
    """All methods except ``paused`` run on a single dedicated thread per role."""

    def __init__(self) -> None:
        self._capture = CaptureSession()
        self._guard = _Guard(resume_when=lambda: _idle_seconds() >= HUMAN_QUIET_SECONDS)
        self._held: set[int] = set()

    def start(self) -> None:
        self._guard.start()

    def stop(self) -> None:
        self._guard.stop()

    @property
    def paused(self) -> bool:
        return self._guard.paused

    @property
    def last_person_input(self) -> float:
        """Wall-clock time when a person last paused the input."""
        event = self._guard.last_event
        return event.timestamp if event is not None else 0.0

    def capture(self, monitor: int | None) -> tuple[Frame, int, int]:
        monitors = list_monitors()
        index = 0 if monitor is None else monitor
        if index >= len(monitors):
            raise RemoteError("not_found", "the monitor does not exist")
        rect = monitors[index].monitor_rect
        return self._capture.screenshot(monitor=index, backend="auto"), rect.left, rect.top

    def windows(self) -> list[dict]:
        return [
            {
                "title": window.title,
                "class": window.class_name,
                "pid": window.pid,
                "rect": window.window_rect.as_tuple(),
                "minimized": window.minimized,
            }
            for window in list_windows()
            if window.title
        ]

    def perform(self, action: dict, check: Callable[[], None]) -> None:
        kind = action["type"]
        self._guard.check = check
        try:
            self._guard.wait_if_paused()
            if kind == "move":
                desktop_input.move(None, action["x"], action["y"])
            elif kind == "click":
                self._held.add(_BUTTON_KEYS[action["button"]])
                desktop_input.click(
                    None, action["x"], action["y"], button=action["button"], clicks=action["clicks"]
                )
            elif kind == "drag":
                self._held.add(_BUTTON_KEYS[action["button"]])
                desktop_input.drag(
                    None,
                    action["x"],
                    action["y"],
                    action["to_x"],
                    action["to_y"],
                    button=action["button"],
                )
            elif kind == "scroll":
                desktop_input.scroll(None, action["x"], action["y"], delta=action["delta"])
            elif kind == "key":
                keys = [desktop_input.resolve_vk(name) for name in action["keys"]]
                self._held.update(keys)
                desktop_input.hotkey(None, *keys)
            elif kind == "text":
                desktop_input.type_text(None, action["text"])
        finally:
            self._guard.check = None
            self.release_keys()

    def release_keys(self) -> None:
        """Release only what this worker pressed, not keys held by a person."""
        held, self._held = self._held, set()
        buttons = {code: name for name, code in _BUTTON_KEYS.items()}
        for code in held:
            if not ctypes.windll.user32.GetAsyncKeyState(code) & 0x8000:
                continue
            if code in buttons:
                _, up = desktop_input._BUTTONS[buttons[code]]
                user32.send_input([desktop_input._mouse_input(up)])
            else:
                desktop_input._send_vk(code, down=False, up=True)

    def get_clipboard(self) -> str:
        return clipboard.get_clipboard_text()

    def set_clipboard(self, text: str) -> None:
        clipboard.set_clipboard_text(text)


@dataclass(frozen=True)
class _FrameInfo:
    session: str
    created: float
    generation: int
    person_input: float
    left: int
    top: int
    width: int
    height: int
    factor: int


@dataclass(eq=False)
class _Lease:
    session: str
    deadline: float
    active: bool = True
    timer: asyncio.TimerHandle | None = None

    @property
    def valid(self) -> bool:
        return self.active and time.monotonic() < self.deadline


def _number(value: object, low: int, high: int, name: str) -> int:
    if type(value) is not int or not low <= value <= high:
        raise RemoteError("invalid", f"{name} must be an integer from {low} to {high}")
    return value


class DesktopBackend:
    def __init__(self, driver=None) -> None:
        self._driver = driver or WindowsDriver()
        # One input thread: cleanup queued after an action always runs after it.
        self._input = ThreadPoolExecutor(1, "remote-input")
        self._screen = ThreadPoolExecutor(1, "remote-screen")
        self._frames: OrderedDict[str, _FrameInfo] = OrderedDict()
        self._generation = 0
        self._lease: _Lease | None = None
        self._closed: set[str] = set()

    def start(self) -> None:
        self._driver.start()

    def stop(self) -> None:
        if self._lease is not None:
            self._end(self._lease)
        self._input.shutdown(wait=True)
        self._screen.shutdown(wait=True)
        self._driver.stop()

    async def _run(self, executor: ThreadPoolExecutor, function, *args):
        return await asyncio.get_running_loop().run_in_executor(executor, function, *args)

    async def call(
        self, session: str, agent: AgentPolicy, method: str, params: dict, blob: bytes
    ) -> tuple[object, bytes]:
        if session in self._closed:
            raise RemoteError("closed", "the session is closed")
        if method == "screen.capture":
            return await self._capture(session, params)
        if method == "screen.windows":
            return {"windows": await self._run(self._screen, self._driver.windows)}, b""
        if method in ("input.acquire", "input.renew"):
            return self._acquire(session, params, renew=method == "input.renew"), b""
        if method == "input.release":
            await self._release(session)
            return {}, b""
        if method == "input.action":
            return await self._action(session, params), b""
        if method == "clipboard.get":
            text = await self._run(self._screen, self._driver.get_clipboard)
            if len(text) > MAX_CLIPBOARD:
                raise RemoteError("too_large", "the clipboard text is too large")
            return {"text": text}, b""
        if method == "clipboard.set":
            text = params.get("text")
            if not isinstance(text, str) or len(text) > MAX_CLIPBOARD or "\0" in text:
                raise RemoteError("invalid", "invalid clipboard text")
            await self._run(self._screen, self._driver.set_clipboard, text)
            return {}, b""
        raise RemoteError("unavailable", "unknown desktop method")

    async def _capture(self, session: str, params: dict) -> tuple[dict, bytes]:
        monitor = params.get("monitor")
        if monitor is not None:
            _number(monitor, 0, 63, "monitor")
        max_size = _number(params.get("max_size", 1600), 64, 16384, "max_size")
        generation = self._generation
        person_input = self._driver.last_person_input

        def work():
            frame, left, top = self._driver.capture(monitor)
            factor = max(1, -(-max(frame.width, frame.height) // max_size))
            return frame, left, top, factor, encode_png(frame, factor)

        frame, left, top, factor, (png, width, height) = await self._run(self._screen, work)
        frame_id = uuid.uuid4().hex
        self._frames[frame_id] = _FrameInfo(
            session,
            time.monotonic(),
            generation,
            person_input,
            left,
            top,
            frame.width,
            frame.height,
            factor,
        )
        while len(self._frames) > MAX_FRAMES:
            self._frames.popitem(last=False)
        return {
            "frame_id": frame_id,
            "width": width,
            "height": height,
            "origin": [left, top],
            "scale": factor,
            "paused": self._driver.paused,
        }, png

    def _acquire(self, session: str, params: dict, *, renew: bool) -> dict:
        seconds = _number(params.get("seconds", 30), 1, MAX_LEASE_SECONDS, "seconds")
        lease = self._lease
        if lease is not None and not lease.valid:
            self._end(lease)
            lease = None
        if lease is not None and lease.session != session:
            raise RemoteError("busy", "another agent controls the input")
        if lease is None:
            if renew:
                raise RemoteError("no_lease", "the input lease has ended")
            lease = self._lease = _Lease(session, 0.0)
        lease.deadline = time.monotonic() + seconds
        if lease.timer is not None:
            lease.timer.cancel()
        lease.timer = asyncio.get_running_loop().call_later(seconds, self._end, lease)
        return {"seconds": seconds, "paused": self._driver.paused}

    def _end(self, lease: _Lease):
        """Stop a lease. The returned future completes when its keys are released."""
        lease.active = False
        if lease.timer is not None:
            lease.timer.cancel()
        if self._lease is lease:
            self._lease = None
        return self._input.submit(self._driver.release_keys)

    async def _release(self, session: str) -> None:
        lease = self._lease
        if lease is not None and lease.session == session:
            await asyncio.wrap_future(self._end(lease))

    async def _action(self, session: str, params: dict) -> dict:
        lease = self._lease
        if lease is None or lease.session != session or not lease.valid:
            raise RemoteError("no_lease", "acquire the input lease first")
        if self._driver.paused:
            self._generation += 1
            raise RemoteError("paused", "a person is using the desktop")
        frame = self._frames.get(params.get("frame_id")) if isinstance(
            params.get("frame_id"), str
        ) else None
        if (
            frame is None
            or frame.session != session
            or frame.generation != self._generation
            or frame.person_input != self._driver.last_person_input
            or time.monotonic() - frame.created > FRAME_SECONDS
        ):
            raise RemoteError("stale_frame", "capture the screen again before acting")
        raw = params.get("actions")
        if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_ACTIONS:
            raise RemoteError("invalid", f"actions must contain 1 to {MAX_ACTIONS} items")
        actions = [self._parse(item, frame) for item in raw]
        # Every batch invalidates all frames, including those of other agents.
        self._generation += 1

        def check() -> None:
            if not lease.valid:
                raise InputStopped("lease")

        def work() -> None:
            for action in actions:
                check()
                self._driver.perform(action, check)

        try:
            await self._run(self._input, work)
        except InputStopped as exc:
            if str(exc) == "paused":
                raise RemoteError("paused", "a person interrupted the input") from None
            raise RemoteError("no_lease", "the input lease has ended") from None
        except PhantomLilithError as exc:
            raise RemoteError("input_failed", str(exc)) from None
        finally:
            # Also reject frames captured while the batch was running.
            self._generation += 1
        return {"performed": len(actions)}

    def _parse(self, raw: object, frame: _FrameInfo) -> dict:
        if not isinstance(raw, dict):
            raise RemoteError("invalid", "an action must be an object")
        kind = raw.get("type")

        def point(x_name: str, y_name: str) -> tuple[int, int]:
            result = []
            for name, start, size in (
                (x_name, frame.left, frame.width),
                (y_name, frame.top, frame.height),
            ):
                value = _number(raw.get(name), 0, (size - 1) // frame.factor, name)
                # Aim at the middle of the pixels merged by downscaling.
                result.append(start + min(value * frame.factor + frame.factor // 2, size - 1))
            return result[0], result[1]

        if kind == "text":
            text = raw.get("text")
            # type_text sends UTF-16 units one by one, so reject other planes.
            if (
                not isinstance(text, str)
                or not 1 <= len(text) <= MAX_TEXT
                or any(ord(char) > 0xFFFF for char in text)
            ):
                raise RemoteError("invalid", f"text must be 1 to {MAX_TEXT} BMP characters")
            return {"type": kind, "text": text}
        if kind == "key":
            keys = raw.get("keys")
            if (
                not isinstance(keys, list)
                or not 1 <= len(keys) <= 5
                or not all(isinstance(key, str) for key in keys)
            ):
                raise RemoteError("invalid", "keys must contain 1 to 5 key names")
            try:
                for key in keys:
                    if not 1 <= desktop_input.resolve_vk(key) <= 254:
                        raise RemoteError("invalid", "unknown key")
            except (DebuggerError, ValueError):
                raise RemoteError("invalid", "unknown key") from None
            return {"type": kind, "keys": keys}
        if kind not in ("move", "click", "drag", "scroll"):
            raise RemoteError("invalid", "unknown action type")
        x, y = point("x", "y")
        action = {"type": kind, "x": x, "y": y}
        if kind in ("click", "drag"):
            action["button"] = raw.get("button", "left")
            if action["button"] not in ("left", "right", "middle"):
                raise RemoteError("invalid", "unknown mouse button")
        if kind == "click":
            action["clicks"] = _number(raw.get("clicks", 1), 1, 3, "clicks")
        if kind == "drag":
            action["to_x"], action["to_y"] = point("to_x", "to_y")
        if kind == "scroll":
            action["delta"] = _number(raw.get("delta"), -12000, 12000, "delta")
        return action

    async def close_session(self, session: str) -> None:
        self._closed.add(session)
        for frame_id in [key for key, item in self._frames.items() if item.session == session]:
            del self._frames[frame_id]
        await self._release(session)
