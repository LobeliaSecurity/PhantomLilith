from __future__ import annotations

import ctypes
import ctypes.wintypes

from phantomlilith.errors import check_handle
from phantomlilith.structs.gui import BITMAPINFO

gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)

HDC = ctypes.wintypes.HDC
HGDIOBJ = ctypes.wintypes.HGDIOBJ
HBITMAP = ctypes.wintypes.HBITMAP
BOOL = ctypes.wintypes.BOOL
DWORD = ctypes.wintypes.DWORD
INT = ctypes.c_int
UINT = ctypes.wintypes.UINT
LONG = ctypes.wintypes.LONG

gdi32.CreateCompatibleDC.argtypes = [HDC]
gdi32.CreateCompatibleDC.restype = HDC

gdi32.CreateCompatibleBitmap.argtypes = [HDC, INT, INT]
gdi32.CreateCompatibleBitmap.restype = HBITMAP

gdi32.SelectObject.argtypes = [HDC, HGDIOBJ]
gdi32.SelectObject.restype = HGDIOBJ

gdi32.BitBlt.argtypes = [HDC, INT, INT, INT, INT, HDC, INT, INT, DWORD]
gdi32.BitBlt.restype = BOOL

gdi32.GetDIBits.argtypes = [
    HDC,
    HBITMAP,
    UINT,
    UINT,
    ctypes.c_void_p,
    ctypes.POINTER(BITMAPINFO),
    UINT,
]
gdi32.GetDIBits.restype = INT

gdi32.DeleteObject.argtypes = [HGDIOBJ]
gdi32.DeleteObject.restype = BOOL

gdi32.DeleteDC.argtypes = [HDC]
gdi32.DeleteDC.restype = BOOL


def create_compatible_dc(hdc: int) -> int:
    return check_handle(gdi32.CreateCompatibleDC(hdc), "CreateCompatibleDC")


def create_compatible_bitmap(hdc: int, width: int, height: int) -> int:
    return check_handle(
        gdi32.CreateCompatibleBitmap(hdc, int(width), int(height)),
        "CreateCompatibleBitmap",
    )
