from __future__ import annotations

import ctypes
import struct
import time
import zlib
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
        pixel_bytes = self._pixel_bytes()
        header_size = 14 + 40
        file_size = header_size + len(pixel_bytes)
        file_header = struct.pack("<2sIHHI", b"BM", file_size, 0, 0, header_size)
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

    def to_png(self) -> bytes:
        raw = bytearray()
        stride = self.width * 4
        pixels = self._pixel_bytes()
        for row in range(self.height):
            raw.append(0)
            start = row * stride
            line = pixels[start : start + stride]
            rgba = bytearray(len(line))
            for index in range(0, len(line), 4):
                rgba[index] = line[index + 2]
                rgba[index + 1] = line[index + 1]
                rgba[index + 2] = line[index]
                rgba[index + 3] = line[index + 3] or 255
            raw.extend(rgba)
        compressed = zlib.compress(bytes(raw), 9)

        def chunk(tag: bytes, data: bytes) -> bytes:
            crc = zlib.crc32(tag + data) & 0xFFFFFFFF
            return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

        ihdr = struct.pack(">IIBBBBB", self.width, self.height, 8, 6, 0, 0, 0)
        return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", compressed) + chunk(b"IEND", b"")

    def save(self, path: str | Path) -> Path:
        target = Path(path)
        suffix = target.suffix.lower()
        if suffix == ".png":
            target.write_bytes(self.to_png())
        else:
            target.write_bytes(self.to_bmp())
        return target

    def region_bytes(self, x: int, y: int, width: int, height: int) -> bytes:
        if x < 0 or y < 0 or width <= 0 or height <= 0:
            raise DebuggerError("invalid frame region")
        if x + width > self.width or y + height > self.height:
            raise DebuggerError("frame region is out of bounds")
        pixels = self._pixel_bytes()
        stride = self.width * 4
        rows = []
        for row in range(y, y + height):
            start = row * stride + x * 4
            rows.append(pixels[start : start + width * 4])
        return b"".join(rows)

    def diff(self, other: "Frame") -> dict:
        if self.width != other.width or self.height != other.height:
            return {
                "changed": True,
                "changed_pixels": max(self.width * self.height, other.width * other.height),
                "bbox": None,
            }
        left = self._pixel_bytes()
        right = other._pixel_bytes()
        if left == right:
            return {"changed": False, "changed_pixels": 0, "bbox": None}
        changed = 0
        min_x, min_y = self.width, self.height
        max_x = max_y = -1
        stride = self.width * 4
        for y in range(self.height):
            row = y * stride
            for x in range(self.width):
                offset = row + x * 4
                if left[offset : offset + 4] != right[offset : offset + 4]:
                    changed += 1
                    if x < min_x:
                        min_x = x
                    if y < min_y:
                        min_y = y
                    if x > max_x:
                        max_x = x
                    if y > max_y:
                        max_y = y
        bbox = None if max_x < 0 else (min_x, min_y, max_x + 1, max_y + 1)
        return {"changed": True, "changed_pixels": changed, "bbox": bbox}

    def _pixel_bytes(self) -> bytes:
        if self.width <= 0 or self.height <= 0:
            raise DebuggerError("frame has no pixels")
        expected = self.width * self.height * 4
        if len(self.pixels) < expected:
            raise DebuggerError("frame pixel buffer is truncated")
        return self.pixels[:expected]

    def __repr__(self) -> str:
        return (
            f"Frame(index={self.index}, size={self.width}x{self.height}, "
            f"source={self.source!r})"
        )


class _GdiSurface:
    def __init__(self) -> None:
        self.hwnd = 0
        self.width = 0
        self.height = 0
        self.screen_dc = 0
        self.memory_dc = 0
        self.bitmap = 0
        self.previous = 0
        self.buffer = None
        self.info = BITMAPINFO()

    def ensure(self, hwnd: int | None, width: int, height: int) -> None:
        handle = int(hwnd) if hwnd else 0
        if (
            self.memory_dc
            and self.bitmap
            and self.hwnd == handle
            and self.width == width
            and self.height == height
        ):
            if not self.previous:
                self.previous = int(gdi32.gdi32.SelectObject(self.memory_dc, self.bitmap) or 0)
            return
        self.close()
        if width <= 0 or height <= 0:
            raise DebuggerError("capture size must be positive")
        self.hwnd = handle
        self.width = int(width)
        self.height = int(height)
        self.screen_dc = int(user32.user32.GetDC(self.hwnd) or 0)
        if not self.screen_dc:
            raise Win32Error.from_last_error("GetDC")
        self.memory_dc = gdi32.create_compatible_dc(self.screen_dc)
        self.bitmap = gdi32.create_compatible_bitmap(self.screen_dc, self.width, self.height)
        self.previous = int(gdi32.gdi32.SelectObject(self.memory_dc, self.bitmap) or 0)
        self.buffer = ctypes.create_string_buffer(self.width * self.height * 4)
        self.info = BITMAPINFO()
        self.info.bmiHeader.biSize = 40
        self.info.bmiHeader.biWidth = self.width
        self.info.bmiHeader.biHeight = -self.height
        self.info.bmiHeader.biPlanes = 1
        self.info.bmiHeader.biBitCount = 32
        self.info.bmiHeader.biCompression = DibColors.BI_RGB

    def pixels(self) -> bytes:
        if self.memory_dc and self.previous:
            gdi32.gdi32.SelectObject(self.memory_dc, self.previous)
            self.previous = 0
        copied = gdi32.gdi32.GetDIBits(
            self.memory_dc,
            self.bitmap,
            0,
            self.height,
            self.buffer,
            ctypes.byref(self.info),
            DibColors.DIB_RGB_COLORS,
        )
        if not copied:
            raise Win32Error.from_last_error("GetDIBits")
        return self.buffer.raw

    def close(self) -> None:
        if self.memory_dc and self.previous:
            gdi32.gdi32.SelectObject(self.memory_dc, self.previous)
        if self.bitmap:
            gdi32.gdi32.DeleteObject(self.bitmap)
        if self.memory_dc:
            gdi32.gdi32.DeleteDC(self.memory_dc)
        if self.screen_dc:
            user32.user32.ReleaseDC(self.hwnd, self.screen_dc)
        self.hwnd = 0
        self.width = 0
        self.height = 0
        self.screen_dc = 0
        self.memory_dc = 0
        self.bitmap = 0
        self.previous = 0
        self.buffer = None


class CaptureSession:
    def __init__(self) -> None:
        self._surface = _GdiSurface()
        self._last: Frame | None = None
        self._dxgi = None

    def close(self) -> None:
        self._surface.close()
        if self._dxgi is not None:
            try:
                self._dxgi.close()
            except Exception:
                pass
            self._dxgi = None
        self._last = None

    def __enter__(self) -> "CaptureSession":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def screenshot(
        self,
        *,
        hwnd: int | None = None,
        pid: int | None = None,
        monitor: int | None = None,
        client_only: bool = False,
        backend: str = "gdi",
        reuse_unchanged: bool = False,
    ) -> Frame:
        ensure_gui_ready()
        backend_name = (backend or "gdi").lower()
        if backend_name not in {"auto", "gdi", "dxgi"}:
            raise DebuggerError(f"unknown capture backend: {backend}")
        frame = None
        if backend_name in {"auto", "dxgi"} and hwnd is None and pid is None:
            try:
                frame = self._screenshot_dxgi(monitor=monitor)
            except Exception:
                if backend_name == "dxgi":
                    raise
        if frame is None and backend_name == "dxgi" and (hwnd is not None or pid is not None):
            try:
                frame = self._screenshot_dxgi_window(
                    _resolve_hwnd(hwnd=hwnd, pid=pid),
                    client_only=client_only,
                )
            except Exception:
                raise
        if frame is None:
            if hwnd is not None or pid is not None:
                frame = self._capture_window(_resolve_hwnd(hwnd=hwnd, pid=pid), client_only=client_only)
            else:
                rect, source = _resolve_monitor(monitor)
                frame = self._capture_screen(rect, source)
        if reuse_unchanged and self._last is not None and self._last.pixels == frame.pixels:
            reused = Frame(
                width=self._last.width,
                height=self._last.height,
                pixels=self._last.pixels,
                timestamp=time.time(),
                source=frame.source,
                extra={"unchanged": True},
            )
            return reused
        self._last = frame
        return frame

    def _screenshot_dxgi(self, monitor: int | None) -> Frame:
        from phantomlilith.api.dxgi import DxgiDuplicator

        if self._dxgi is None:
            self._dxgi = DxgiDuplicator()
        rect, source = _resolve_monitor(monitor)
        pixels, width, height = self._dxgi.capture_rect(rect)
        return Frame(width=width, height=height, pixels=pixels, timestamp=time.time(), source=source)

    def _screenshot_dxgi_window(self, hwnd: int, *, client_only: bool) -> Frame:
        info = window_from_hwnd(hwnd)
        if info.minimized:
            raise DebuggerError("cannot capture a minimized window")
        target = info.client_screen_rect if client_only else info.window_rect
        from phantomlilith.api.dxgi import DxgiDuplicator

        if self._dxgi is None:
            self._dxgi = DxgiDuplicator()
        pixels, width, height = self._dxgi.capture_rect(target)
        return Frame(
            width=width,
            height=height,
            pixels=pixels,
            timestamp=time.time(),
            source=f"hwnd:0x{hwnd:X}",
        )

    def _capture_window(self, hwnd: int, *, client_only: bool) -> Frame:
        handle = require_window(hwnd)
        rect = _window_capture_rect(handle, client_only=client_only)
        flags = PrintWindowFlags.PW_RENDERFULLCONTENT
        if client_only:
            flags |= PrintWindowFlags.PW_CLIENTONLY
        self._surface.ensure(handle, rect.width, rect.height)
        printed = bool(user32.user32.PrintWindow(handle, self._surface.memory_dc, flags))
        if not printed:
            getter = user32.user32.GetDC if client_only else user32.user32.GetWindowDC
            source_dc = int(getter(handle) or 0)
            if not source_dc:
                raise Win32Error.from_last_error("GetDC" if client_only else "GetWindowDC")
            try:
                check_bool(
                    gdi32.gdi32.BitBlt(
                        self._surface.memory_dc,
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
        pixels = self._surface.pixels()
        return Frame(
            width=rect.width,
            height=rect.height,
            pixels=pixels,
            timestamp=time.time(),
            source=f"hwnd:0x{handle:X}",
        )

    def _capture_screen(self, rect: Rect, source: str) -> Frame:
        self._surface.ensure(None, rect.width, rect.height)
        check_bool(
            gdi32.gdi32.BitBlt(
                self._surface.memory_dc,
                0,
                0,
                rect.width,
                rect.height,
                self._surface.screen_dc,
                rect.left,
                rect.top,
                GuiRasterOp.SRCCOPY | GuiRasterOp.CAPTUREBLT,
            ),
            "BitBlt",
        )
        pixels = self._surface.pixels()
        return Frame(
            width=rect.width,
            height=rect.height,
            pixels=pixels,
            timestamp=time.time(),
            source=source,
        )


_default_session: CaptureSession | None = None


def _session() -> CaptureSession:
    global _default_session
    if _default_session is None:
        _default_session = CaptureSession()
    return _default_session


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
    backend: str = "auto",
) -> Frame:
    return _session().screenshot(
        hwnd=hwnd,
        pid=pid,
        monitor=monitor,
        client_only=client_only,
        backend=backend,
        reuse_unchanged=False,
    )


def stream_frames(
    *,
    hwnd: int | None = None,
    pid: int | None = None,
    monitor: int | None = None,
    fps: float = 10,
    on_frame: Callable[[Frame], object] | None = None,
    max_frames: int | None = None,
    client_only: bool = False,
    backend: str = "auto",
) -> Iterator[Frame]:
    if fps is not None and fps < 0:
        raise DebuggerError("fps must be >= 0")
    interval = 0.0 if not fps else 1.0 / float(fps)
    index = 0
    next_tick = time.monotonic()
    session = CaptureSession()
    try:
        while max_frames is None or index < int(max_frames):
            frame = session.screenshot(
                hwnd=hwnd,
                pid=pid,
                monitor=monitor,
                client_only=client_only,
                backend=backend,
                reuse_unchanged=True,
            )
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
    finally:
        session.close()
