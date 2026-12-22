from __future__ import annotations

import ctypes


class PhantomLilithError(Exception):
    """Base error for PhantomLilith."""


class Win32Error(PhantomLilithError):
    def __init__(self, code: int, message: str | None = None, api: str | None = None) -> None:
        self.code = int(code)
        self.api = api
        self.message = message or _format_win32_message(self.code)
        detail = self.message
        if api:
            detail = f"{api} failed: {detail}"
        super().__init__(detail)

    @classmethod
    def from_last_error(cls, api: str | None = None) -> Win32Error:
        return cls(ctypes.get_last_error(), api=api)

    @classmethod
    def from_gle(cls, api: str | None = None) -> Win32Error:
        return cls.from_last_error(api=api)


class NtStatusError(PhantomLilithError):
    def __init__(self, status: int, api: str | None = None) -> None:
        self.status = int(status) & 0xFFFFFFFF
        self.api = api
        name = _status_name(self.status)
        detail = f"NTSTATUS 0x{self.status:08X}"
        if name:
            detail = f"{detail} ({name})"
        if api:
            detail = f"{api} failed: {detail}"
        super().__init__(detail)


class DebuggerError(PhantomLilithError):
    """Debugger session or target process error."""


def _format_win32_message(code: int) -> str:
    buf = ctypes.create_unicode_buffer(1024)
    flags = 0x00001000 | 0x00000200  # FORMAT_MESSAGE_FROM_SYSTEM | IGNORE_INSERTS
    written = ctypes.windll.kernel32.FormatMessageW(
        flags, None, code, 0, buf, len(buf), None
    )
    if written:
        return buf.value.strip()
    return f"Win32 error {code}"


def _status_name(status: int) -> str | None:
    try:
        from phantomlilith import defines

        return defines.StatusCodes.getStr(status)
    except Exception:
        return None


def raise_last_error(api: str) -> None:
    raise Win32Error.from_last_error(api=api)


def check_bool(result: int, api: str) -> int:
    if not result:
        raise_last_error(api)
    return result


def check_handle(result: int | None, api: str) -> int:
    if not result:
        raise_last_error(api)
    return int(result)


def check_ntstatus(status: int, api: str) -> int:
    status = int(status)
    if status < 0:
        raise NtStatusError(status, api=api)
    return status
