from __future__ import annotations

from phantomlilith.errors import Win32Error
from phantomlilith.log import logger


class Handle:
    """Win32 HANDLE with optional ownership."""

    def __init__(self, value: int | None, *, owns: bool = True, api: str | None = None) -> None:
        self.value = int(value) if value else 0
        self.owns = owns
        self.api = api
        self._closed = False

    def __bool__(self) -> bool:
        return bool(self.value) and not self._closed

    def __int__(self) -> int:
        return self.value

    def __repr__(self) -> str:
        state = "closed" if self._closed else f"0x{self.value:X}"
        owner = "owned" if self.owns else "borrowed"
        return f"Handle({state}, {owner})"

    def close(self) -> None:
        if self._closed or not self.owns or not self.value:
            self._closed = True
            self.value = 0
            return
        from phantomlilith.api import kernel32

        handle = self.value
        self.value = 0
        self._closed = True
        if not kernel32.kernel32.CloseHandle(handle):
            err = Win32Error.from_last_error(api="CloseHandle")
            logger.debug("CloseHandle failed for 0x%X: %s", handle, err)

    def detach(self) -> int:
        value = self.value
        self.owns = False
        self.value = 0
        self._closed = True
        return value

    def __enter__(self) -> Handle:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass
