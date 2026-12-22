from __future__ import annotations

import ctypes


class Structure(ctypes.Structure):
    def getDict(self) -> dict:
        return {name: getattr(self, name) for name, _type in self._fields_}

    def as_bytes(self) -> bytes:
        return ctypes.string_at(ctypes.byref(self), ctypes.sizeof(self))

    @classmethod
    def from_bytes(cls, data: bytes):
        obj = cls()
        ctypes.memmove(ctypes.byref(obj), data, min(len(data), ctypes.sizeof(cls)))
        return obj

    @classmethod
    def sizeof(cls) -> int:
        return ctypes.sizeof(cls)
