from __future__ import annotations

import ctypes
import ctypes.wintypes

from phantomlilith.errors import DebuggerError
from phantomlilith.window import Rect

ole32 = ctypes.WinDLL("ole32")
d3d11 = ctypes.WinDLL("d3d11")

HRESULT = ctypes.c_long
HANDLE = ctypes.c_void_p
UINT = ctypes.wintypes.UINT

ole32.CoInitializeEx.argtypes = [ctypes.c_void_p, ctypes.wintypes.DWORD]
ole32.CoInitializeEx.restype = HRESULT


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.wintypes.DWORD),
        ("Data2", ctypes.wintypes.WORD),
        ("Data3", ctypes.wintypes.WORD),
        ("Data4", ctypes.wintypes.BYTE * 8),
    ]


def _guid(text: str) -> GUID:
    import uuid

    value = uuid.UUID(text)
    data = value.bytes_le
    guid = GUID()
    ctypes.memmove(ctypes.byref(guid), data, 16)
    return guid


IID_IDXGIDevice = _guid("54ec77fa-1377-44e6-8c32-88fd5f44c84c")
IID_IDXGIAdapter = _guid("2411e7e1-12ac-4ccf-bd14-9798e8534dc0")
IID_IDXGIOutput = _guid("ae02eedb-c735-4690-8d52-5a8dc20213aa")
IID_IDXGIOutput1 = _guid("00cddea8-939b-4b83-a340-a685226666cc")
IID_ID3D11Texture2D = _guid("6f15aaf2-d208-4e89-9ab4-489535d34f9c")

D3D_DRIVER_TYPE_HARDWARE = 1
D3D11_SDK_VERSION = 7
D3D11_CREATE_DEVICE_BGRA_SUPPORT = 0x20
D3D11_USAGE_STAGING = 3
D3D11_CPU_ACCESS_READ = 0x20000
DXGI_FORMAT_B8G8R8A8_UNORM = 87
DXGI_ERROR_WAIT_TIMEOUT = 0x887A0027


class DXGI_SAMPLE_DESC(ctypes.Structure):
    _fields_ = [("Count", UINT), ("Quality", UINT)]


class D3D11_TEXTURE2D_DESC(ctypes.Structure):
    _fields_ = [
        ("Width", UINT),
        ("Height", UINT),
        ("MipLevels", UINT),
        ("ArraySize", UINT),
        ("Format", UINT),
        ("SampleDesc", DXGI_SAMPLE_DESC),
        ("Usage", UINT),
        ("BindFlags", UINT),
        ("CPUAccessFlags", UINT),
        ("MiscFlags", UINT),
    ]


class D3D11_MAPPED_SUBRESOURCE(ctypes.Structure):
    _fields_ = [
        ("pData", ctypes.c_void_p),
        ("RowPitch", UINT),
        ("DepthPitch", UINT),
    ]


class DXGI_OUTDUPL_POINTER_POSITION(ctypes.Structure):
    _fields_ = [("PositionX", ctypes.c_int), ("PositionY", ctypes.c_int), ("Visible", ctypes.wintypes.BOOL)]


class DXGI_OUTDUPL_FRAME_INFO(ctypes.Structure):
    _fields_ = [
        ("LastPresentTime", ctypes.c_longlong),
        ("LastMouseUpdateTime", ctypes.c_longlong),
        ("AccumulatedFrames", UINT),
        ("RectsCoalesced", ctypes.wintypes.BOOL),
        ("ProtectedContentMaskedOut", ctypes.wintypes.BOOL),
        ("PointerPosition", DXGI_OUTDUPL_POINTER_POSITION),
        ("TotalMetadataBufferSize", UINT),
        ("PointerShapeBufferSize", UINT),
    ]


def _vtbl(obj: int, index: int):
    table = ctypes.cast(obj, ctypes.POINTER(ctypes.c_void_p))[0]
    return ctypes.cast(table, ctypes.POINTER(ctypes.c_void_p))[index]


def _call(obj: int, index: int, restype, argtypes, *args):
    proto = ctypes.WINFUNCTYPE(restype, ctypes.c_void_p, *argtypes)
    return proto(_vtbl(obj, index))(obj, *args)


def _release(obj: int | None) -> None:
    if obj:
        _call(obj, 2, ctypes.c_ulong, [])


def _qi(obj: int, iid: GUID) -> int:
    out = ctypes.c_void_p()
    hr = _call(obj, 0, HRESULT, [ctypes.POINTER(GUID), ctypes.POINTER(ctypes.c_void_p)], ctypes.byref(iid), ctypes.byref(out))
    if hr < 0 or not out.value:
        raise DebuggerError(f"QueryInterface failed: 0x{hr & 0xFFFFFFFF:08X}")
    return int(out.value)


class DxgiDuplicator:
    def __init__(self) -> None:
        ole32.CoInitializeEx(None, 0x0)
        self.device = ctypes.c_void_p()
        self.context = ctypes.c_void_p()
        self.duplication = 0
        self.staging = 0
        self.width = 0
        self.height = 0
        feature = UINT(0)
        create = d3d11.D3D11CreateDevice
        create.argtypes = [
            ctypes.c_void_p,
            UINT,
            ctypes.c_void_p,
            UINT,
            ctypes.c_void_p,
            UINT,
            UINT,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(UINT),
            ctypes.POINTER(ctypes.c_void_p),
        ]
        create.restype = HRESULT
        hr = create(
            None,
            D3D_DRIVER_TYPE_HARDWARE,
            None,
            D3D11_CREATE_DEVICE_BGRA_SUPPORT,
            None,
            0,
            D3D11_SDK_VERSION,
            ctypes.byref(self.device),
            ctypes.byref(feature),
            ctypes.byref(self.context),
        )
        if hr < 0 or not self.device.value:
            raise DebuggerError(f"D3D11CreateDevice failed: 0x{hr & 0xFFFFFFFF:08X}")
        dxgi_device = _qi(int(self.device.value), IID_IDXGIDevice)
        try:
            adapter = ctypes.c_void_p()
            hr = _call(dxgi_device, 7, HRESULT, [ctypes.POINTER(ctypes.c_void_p)], ctypes.byref(adapter))
            if hr < 0 or not adapter.value:
                raise DebuggerError("IDXGIDevice.GetAdapter failed")
            try:
                output = ctypes.c_void_p()
                hr = _call(int(adapter.value), 7, HRESULT, [UINT, ctypes.POINTER(ctypes.c_void_p)], 0, ctypes.byref(output))
                if hr < 0 or not output.value:
                    raise DebuggerError("IDXGIAdapter.EnumOutputs failed")
                try:
                    output1 = _qi(int(output.value), IID_IDXGIOutput1)
                    try:
                        duplication = ctypes.c_void_p()
                        hr = _call(
                            output1,
                            22,
                            HRESULT,
                            [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)],
                            int(self.device.value),
                            ctypes.byref(duplication),
                        )
                        if hr < 0 or not duplication.value:
                            raise DebuggerError(f"DuplicateOutput failed: 0x{hr & 0xFFFFFFFF:08X}")
                        self.duplication = int(duplication.value)
                    finally:
                        _release(output1)
                finally:
                    _release(int(output.value))
            finally:
                _release(int(adapter.value))
        finally:
            _release(dxgi_device)

    def close(self) -> None:
        if self.staging:
            _release(self.staging)
            self.staging = 0
        if self.duplication:
            _release(self.duplication)
            self.duplication = 0
        if self.context.value:
            _release(int(self.context.value))
            self.context = ctypes.c_void_p()
        if self.device.value:
            _release(int(self.device.value))
            self.device = ctypes.c_void_p()

    def _ensure_staging(self, width: int, height: int) -> None:
        if self.staging and self.width == width and self.height == height:
            return
        if self.staging:
            _release(self.staging)
            self.staging = 0
        desc = D3D11_TEXTURE2D_DESC()
        desc.Width = width
        desc.Height = height
        desc.MipLevels = 1
        desc.ArraySize = 1
        desc.Format = DXGI_FORMAT_B8G8R8A8_UNORM
        desc.SampleDesc.Count = 1
        desc.Usage = D3D11_USAGE_STAGING
        desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ
        texture = ctypes.c_void_p()
        hr = _call(
            int(self.device.value),
            5,
            HRESULT,
            [ctypes.POINTER(D3D11_TEXTURE2D_DESC), ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)],
            ctypes.byref(desc),
            None,
            ctypes.byref(texture),
        )
        if hr < 0 or not texture.value:
            raise DebuggerError("CreateTexture2D failed")
        self.staging = int(texture.value)
        self.width = width
        self.height = height

    def capture_rect(self, rect: Rect) -> tuple[bytes, int, int]:
        info = DXGI_OUTDUPL_FRAME_INFO()
        resource = ctypes.c_void_p()
        hr = -1
        for _ in range(12):
            info = DXGI_OUTDUPL_FRAME_INFO()
            resource = ctypes.c_void_p()
            hr = _call(
                self.duplication,
                8,
                HRESULT,
                [UINT, ctypes.POINTER(DXGI_OUTDUPL_FRAME_INFO), ctypes.POINTER(ctypes.c_void_p)],
                250,
                ctypes.byref(info),
                ctypes.byref(resource),
            )
            if hr >= 0 and resource.value and int(info.AccumulatedFrames) > 0:
                break
            if resource.value:
                _release(int(resource.value))
                _call(self.duplication, 14, HRESULT, [])
                resource = ctypes.c_void_p()
        if hr < 0 or not resource.value:
            raise DebuggerError(f"AcquireNextFrame failed: 0x{hr & 0xFFFFFFFF:08X}")
        texture = 0
        try:
            texture = _qi(int(resource.value), IID_ID3D11Texture2D)
            desc = D3D11_TEXTURE2D_DESC()
            _call(texture, 10, None, [ctypes.POINTER(D3D11_TEXTURE2D_DESC)], ctypes.byref(desc))
            width = int(desc.Width)
            height = int(desc.Height)
            self._ensure_staging(width, height)
            _call(int(self.context.value), 47, None, [ctypes.c_void_p, ctypes.c_void_p], self.staging, texture)
            mapped = D3D11_MAPPED_SUBRESOURCE()
            hr = _call(
                int(self.context.value),
                14,
                HRESULT,
                [ctypes.c_void_p, UINT, UINT, UINT, ctypes.POINTER(D3D11_MAPPED_SUBRESOURCE)],
                self.staging,
                0,
                1,
                0,
                ctypes.byref(mapped),
            )
            if hr < 0 or not mapped.pData:
                raise DebuggerError("Map failed")
            try:
                pitch = int(mapped.RowPitch)
                raw = ctypes.string_at(mapped.pData, pitch * height)
            finally:
                _call(int(self.context.value), 15, None, [ctypes.c_void_p, UINT], self.staging, 0)
        finally:
            if texture:
                _release(texture)
            _release(int(resource.value))
            _call(self.duplication, 14, HRESULT, [])
        left = max(int(rect.left), 0)
        top = max(int(rect.top), 0)
        crop_w = min(int(rect.width), width - left)
        crop_h = min(int(rect.height), height - top)
        if crop_w <= 0 or crop_h <= 0:
            raise DebuggerError("DXGI crop is empty")
        if left == 0 and top == 0 and crop_w == width and crop_h == height and pitch == width * 4:
            return raw[: width * height * 4], width, height
        rows = []
        for y in range(top, top + crop_h):
            start = y * pitch + left * 4
            rows.append(raw[start : start + crop_w * 4])
        return b"".join(rows), crop_w, crop_h
