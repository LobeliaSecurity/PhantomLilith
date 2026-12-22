from __future__ import annotations

import ctypes
import struct
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from phantomlilith.api import gdi32, user32
from phantomlilith.defines import DibColors, GuiRasterOp, PrintWindowFlags, SystemMetrics
from phantomlilith.errors import DebuggerError, Win32Error, check_bool
from phantomlilith.structs.gui import BITMAPINFO
from phantomlilith.window import (
    Rect,
    ensure_gui_ready,
    list_monitors,
    list_windows,
    require_window,
    window_from_hwnd,
)


@dataclass
class Frame:
    width: int
    height: int
    pixels: bytes
    timestamp: float
    source: str
    index: int = 0
    extra: dict = field(default_factory=dict)

    def to_bmp(self) -> bytes:
        if self.width <= 0 or self.height <= 0:
            raise DebuggerError("frame has no pixels")
        row_stride = self.width * 4
        expected = row_stride * self.height
        if len(self.pixels) < expected:
            raise DebuggerError("frame pixel buffer is truncated")
        pixel_bytes = self.pixels[:expected]
        header_size = 14 + 40
        file_size = header_size + len(pixel_bytes)
        file_header = struct.pack(
            "<2sIHHI",
            b"BM",
            file_size,
            0,
            0,
            header_size,
        )
        info_header = struct.pack(
            "<IiiHHIIiiII",
            40,
            self.width,
            -self.height,
            1,
            32,
            DibColors.BI_RGB,
            len(pixel_bytes),
            0,
            0,
            0,
            0,
        )
        return file_header + info_header + pixel_bytes

    def save(self, path: str | Path) -> Path:
        target = Path(path)
        target.write_bytes(self.to_bmp())
        return target

    def __repr__(self) -> str:
        return (
            f"Frame(index={self.index}, size={self.width}x{self.height}, "
            f"source={self.source!r})"
        )


class _GdiCapture:
    def __init__(self, hwnd: int | None, width: int, height: int) -> None:
        self.hwnd = int(hwnd) if hwnd else 0
        self.width = int(width)
        self.height = int(height)
        self.screen_dc = 0
        self.memory_dc = 0
        self.bitmap = 0
        self.previous = 0

    def __enter__(self) -> "_GdiCapture":
        if self.width <= 0 or self.height <= 0:
            raise DebuggerError("capture size must be positive")
        self.screen_dc = int(user32.user32.GetDC(self.hwnd) or 0)
        if not self.screen_dc:
            raise Win32Error.from_last_error("GetDC")
        self.memory_dc = gdi32.create_compatible_dc(self.screen_dc)
        self.bitmap = gdi32.create_compatible_bitmap(self.screen_dc, self.width, self.height)
        self.previous = int(gdi32.gdi32.SelectObject(self.memory_dc, self.bitmap) or 0)
        return self

    def pixels(self) -> bytes:
        if self.memory_dc and self.previous:
            gdi32.gdi32.SelectObject(self.memory_dc, self.previous)
            self.previous = 0
        info = BITMAPINFO()
        info.bmiHeader.biSize = 40
        info.bmiHeader.biWidth = self.width
        info.bmiHeader.biHeight = -self.height
        info.bmiHeader.biPlanes = 1
        info.bmiHeader.biBitCount = 32
        info.bmiHeader.biCompression = DibColors.BI_RGB
        buffer = ctypes.create_string_buffer(self.width * self.height * 4)
        copied = gdi32.gdi32.GetDIBits(
            self.memory_dc,
            self.bitmap,
            0,
            self.height,
            buffer,
            ctypes.byref(info),
            DibColors.DIB_RGB_COLORS,
        )
        if not copied:
            raise Win32Error.from_last_error("GetDIBits")
        return buffer.raw

    def __exit__(self, exc_type, exc, tb) -> None:
        if self.memory_dc and self.previous:
            gdi32.gdi32.SelectObject(self.memory_dc, self.previous)
        if self.bitmap:
            gdi32.gdi32.DeleteObject(self.bitmap)
        if self.memory_dc:
            gdi32.gdi32.DeleteDC(self.memory_dc)
        if self.screen_dc:
            user32.user32.ReleaseDC(self.hwnd, self.screen_dc)
        self.bitmap = 0
        self.memory_dc = 0
        self.screen_dc = 0
        self.previous = 0


def _virtual_screen_rect() -> Rect:
    left = int(user32.user32.GetSystemMetrics(SystemMetrics.SM_XVIRTUALSCREEN))
    top = int(user32.user32.GetSystemMetrics(SystemMetrics.SM_YVIRTUALSCREEN))
    width = int(user32.user32.GetSystemMetrics(SystemMetrics.SM_CXVIRTUALSCREEN))
    height = int(user32.user32.GetSystemMetrics(SystemMetrics.SM_CYVIRTUALSCREEN))
    if width <= 0 or height <= 0:
        width = int(user32.user32.GetSystemMetrics(SystemMetrics.SM_CXSCREEN))
        height = int(user32.user32.GetSystemMetrics(SystemMetrics.SM_CYSCREEN))
        left = 0
        top = 0
    return Rect(left, top, left + width, top + height)


def _resolve_monitor(monitor: int | None) -> tuple[Rect, str]:
    monitors = list_monitors()
    if monitor is None:
        primary = next((item for item in monitors if item.primary), None)
        if primary is None and monitors:
            primary = monitors[0]
        if primary is None:
            return _virtual_screen_rect(), "desktop"
        return primary.monitor_rect, f"monitor:{primary.index}"
    if int(monitor) < 0:
        return _virtual_screen_rect(), "desktop"
    if int(monitor) >= len(monitors):
        raise DebuggerError(f"monitor not found: {monitor}")
    chosen = monitors[int(monitor)]
    return chosen.monitor_rect, f"monitor:{chosen.index}"


def _window_capture_rect(hwnd: int, *, client_only: bool) -> Rect:
    info = window_from_hwnd(hwnd)
    if info.minimized:
        raise DebuggerError("cannot capture a minimized window")
    if client_only:
        return Rect(0, 0, info.client_rect.width, info.client_rect.height)
    return Rect(0, 0, info.window_rect.width, info.window_rect.height)


def _capture_window(hwnd: int, *, client_only: bool) -> Frame:
    handle = require_window(hwnd)
    rect = _window_capture_rect(handle, client_only=client_only)
    flags = PrintWindowFlags.PW_RENDERFULLCONTENT
    if client_only:
        flags |= PrintWindowFlags.PW_CLIENTONLY
    with _GdiCapture(handle, rect.width, rect.height) as surface:
        printed = bool(user32.user32.PrintWindow(handle, surface.memory_dc, flags))
        if not printed:
            getter = user32.user32.GetDC if client_only else user32.user32.GetWindowDC
            source_dc = int(getter(handle) or 0)
            if not source_dc:
                raise Win32Error.from_last_error("GetDC" if client_only else "GetWindowDC")
            try:
                check_bool(
                    gdi32.gdi32.BitBlt(
                        surface.memory_dc,
                        0,
                        0,
                        rect.width,
                        rect.height,
                        source_dc,
                        0,
                        0,
                        GuiRasterOp.SRCCOPY,
                    ),
                    "BitBlt",
                )
            finally:
                user32.user32.ReleaseDC(handle, source_dc)
        pixels = surface.pixels()
    return Frame(
        width=rect.width,
        height=rect.height,
        pixels=pixels,
        timestamp=time.time(),
        source=f"hwnd:0x{handle:X}",
    )


def _capture_screen(rect: Rect, source: str) -> Frame:
    with _GdiCapture(None, rect.width, rect.height) as surface:
        check_bool(
            gdi32.gdi32.BitBlt(
                surface.memory_dc,
                0,
                0,
                rect.width,
                rect.height,
                surface.screen_dc,
                rect.left,
                rect.top,
                GuiRasterOp.SRCCOPY | GuiRasterOp.CAPTUREBLT,
            ),
            "BitBlt",
        )
        pixels = surface.pixels()
    return Frame(
        width=rect.width,
        height=rect.height,
        pixels=pixels,
        timestamp=time.time(),
        source=source,
    )


def _resolve_hwnd(*, hwnd: int | None, pid: int | None) -> int:
    if hwnd is not None:
        return require_window(hwnd)
    if pid is None:
        raise DebuggerError("hwnd or pid is required for window capture")
    windows = list_windows(pid=int(pid), visible_only=True)
    if not windows:
        raise DebuggerError(f"no visible windows for pid {pid}")
    return windows[0].hwnd


def screenshot(
    *,
    hwnd: int | None = None,
    pid: int | None = None,
    monitor: int | None = None,
    client_only: bool = False,
) -> Frame:
    ensure_gui_ready()
    if hwnd is not None or pid is not None:
        return _capture_window(_resolve_hwnd(hwnd=hwnd, pid=pid), client_only=client_only)
    rect, source = _resolve_monitor(monitor)
    return _capture_screen(rect, source)


def stream_frames(
    *,
    hwnd: int | None = None,
    pid: int | None = None,
    monitor: int | None = None,
    fps: float = 10,
    on_frame: Callable[[Frame], object] | None = None,
    max_frames: int | None = None,
    client_only: bool = False,
) -> Iterator[Frame]:
    if fps is not None and fps < 0:
        raise DebuggerError("fps must be >= 0")
    interval = 0.0 if not fps else 1.0 / float(fps)
    index = 0
    next_tick = time.monotonic()
    while max_frames is None or index < int(max_frames):
        frame = screenshot(hwnd=hwnd, pid=pid, monitor=monitor, client_only=client_only)
        frame.index = index
        if on_frame is not None:
            on_frame(frame)
        yield frame
        index += 1
        if interval:
            next_tick += interval
            delay = next_tick - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            else:
                next_tick = time.monotonic()
