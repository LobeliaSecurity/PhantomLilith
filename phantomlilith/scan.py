from __future__ import annotations

import json
import math
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

VALUE_TYPES = {
    "u8": (1, False, "int"),
    "u16": (2, False, "int"),
    "u32": (4, False, "int"),
    "u64": (8, False, "int"),
    "i8": (1, True, "int"),
    "i16": (2, True, "int"),
    "i32": (4, True, "int"),
    "i64": (8, True, "int"),
    "f32": (4, False, "float"),
    "f64": (8, False, "float"),
    "ptr": (8, False, "int"),
}

COMPARE_MODES = {
    "eq",
    "ne",
    "changed",
    "unchanged",
    "increased",
    "decreased",
    "between",
}


@dataclass
class SearchHit:
    address: int
    size: int
    value: bytes
    region: object | None = None
    module: str | None = None
    rva: int | None = None
    section: str | None = None

    @property
    def preview(self) -> bytes:
        return self.value

    def __repr__(self) -> str:
        module = f", module={self.module!r}" if self.module else ""
        return f"SearchHit(address=0x{self.address:X}, size={self.size}{module})"


@dataclass
class PointerStep:
    address: int
    offset: int
    module: str | None = None
    rva: int | None = None


@dataclass
class PointerChain:
    target: int
    steps: list[PointerStep] = field(default_factory=list)

    @property
    def root(self) -> int | None:
        if not self.steps:
            return None
        return self.steps[0].address

    def __repr__(self) -> str:
        body = " -> ".join(f"0x{step.address:X}+0x{step.offset:X}" for step in self.steps)
        return f"PointerChain(target=0x{self.target:X}, {body})"


def value_width(type_name: str) -> int:
    info = VALUE_TYPES.get(type_name)
    if info is None:
        raise ValueError(f"unsupported value type: {type_name}")
    return info[0]


def pack_value(value, type_name: str, *, endian: str = "little") -> bytes:
    if type_name not in VALUE_TYPES:
        raise ValueError(f"unsupported value type: {type_name}")
    width, signed, kind = VALUE_TYPES[type_name]
    prefix = "<" if endian == "little" else ">"
    if kind == "float":
        fmt = prefix + ("f" if width == 4 else "d")
        return struct.pack(fmt, float(value))
    number = int(value)
    if type_name == "ptr":
        return number.to_bytes(8, endian, signed=False)
    return number.to_bytes(width, endian, signed=signed)


def unpack_value(data: bytes, type_name: str, *, endian: str = "little"):
    width, signed, kind = VALUE_TYPES[type_name]
    blob = data[:width]
    if len(blob) < width:
        raise ValueError("truncated value")
    prefix = "<" if endian == "little" else ">"
    if kind == "float":
        fmt = prefix + ("f" if width == 4 else "d")
        return struct.unpack(fmt, blob)[0]
    if type_name == "ptr":
        return int.from_bytes(blob, endian, signed=False)
    return int.from_bytes(blob, endian, signed=signed)


def compare_values(
    current: bytes,
    previous: bytes | None,
    expect,
    compare: str,
    *,
    value_type: str | None = None,
    endian: str = "little",
    epsilon: float = 0.0,
    bound=None,
) -> bool:
    if compare not in COMPARE_MODES:
        raise ValueError(f"unsupported compare mode: {compare}")
    if compare == "eq":
        return _equals(current, expect, value_type, endian, epsilon)
    if compare == "ne":
        if expect is None:
            return True
        return not _equals(current, expect, value_type, endian, epsilon)
    if compare == "between":
        if expect is None or bound is None:
            raise ValueError("between requires value and bound")
        current_n = _as_number(current, value_type, endian)
        low = _as_number(_ensure_bytes(expect, current, value_type, endian), value_type, endian)
        high = _as_number(_ensure_bytes(bound, current, value_type, endian), value_type, endian)
        if low > high:
            low, high = high, low
        return low <= current_n <= high
    if previous is None:
        return False
    if compare == "changed":
        if value_type in {"f32", "f64"} and epsilon:
            return abs(_as_number(current, value_type, endian) - _as_number(previous, value_type, endian)) > epsilon
        return current != previous
    if compare == "unchanged":
        if value_type in {"f32", "f64"} and epsilon:
            return abs(_as_number(current, value_type, endian) - _as_number(previous, value_type, endian)) <= epsilon
        return current == previous
    current_n = _as_number(current, value_type, endian)
    previous_n = _as_number(previous, value_type, endian)
    if compare == "increased":
        return current_n > previous_n
    if compare == "decreased":
        return current_n < previous_n
    return False


def _equals(current: bytes, expect, value_type: str | None, endian: str, epsilon: float) -> bool:
    if expect is None:
        return False
    expect_bytes = _ensure_bytes(expect, current, value_type, endian)
    if value_type in {"f32", "f64"}:
        left = _as_number(current, value_type, endian)
        right = _as_number(expect_bytes, value_type, endian)
        if math.isnan(left) or math.isnan(right):
            return math.isnan(left) and math.isnan(right)
        return abs(left - right) <= epsilon
    return current[: len(expect_bytes)] == expect_bytes


def _ensure_bytes(value, current: bytes, value_type: str | None, endian: str) -> bytes:
    if isinstance(value, bytes):
        return value
    if value_type:
        return pack_value(value, value_type, endian=endian)
    if isinstance(value, int):
        width = max(len(current), 1)
        return int(value).to_bytes(width, endian, signed=False)
    if isinstance(value, float):
        return pack_value(value, "f64" if len(current) >= 8 else "f32", endian=endian)
    if isinstance(value, str):
        return value.encode("latin1")
    raise TypeError(f"unsupported compare value: {type(value)!r}")


def _as_number(data: bytes, value_type: str | None, endian: str):
    if value_type:
        return unpack_value(data, value_type, endian=endian)
    signed = False
    return int.from_bytes(data, endian, signed=signed)


class ScanSession:
    def __init__(self, memory, name: str = "default") -> None:
        self.memory = memory
        self.name = name
        self.last_hits: list[SearchHit] = []
        self.last_values: dict[int, bytes] = {}
        self.last_scan_size = 0
        self.value_type: str | None = None
        self.endian = "little"
        self.epsilon = 0.0
        self.last_compare = "eq"

    def search(self, pattern: bytes | str, **kwargs) -> list[SearchHit]:
        return self.memory.search(pattern, session=self, **kwargs)

    def search_value(self, value, **kwargs) -> list[SearchHit]:
        return self.memory.search_value(value, session=self, **kwargs)

    def search_string(self, text: str, **kwargs) -> list[SearchHit]:
        return self.memory.search_string(text, session=self, **kwargs)

    def search_pointer(self, target: int, **kwargs) -> list[SearchHit]:
        return self.memory.search_pointer(target, session=self, **kwargs)

    def snapshot_unknown(self, **kwargs) -> list[SearchHit]:
        return self.memory.snapshot_unknown(session=self, **kwargs)

    def rescan(self, hits: Iterable[SearchHit] | Iterable[int] | None = None, **kwargs) -> list[SearchHit]:
        return self.memory.rescan(hits, session=self, **kwargs)

    def store(self, hits: list[SearchHit], *, value_type: str | None = None, scan_size: int = 1) -> None:
        self.last_hits = list(hits)
        self.last_values = {hit.address: hit.value for hit in hits}
        self.last_scan_size = scan_size
        if value_type is not None:
            self.value_type = value_type

    def save(self, path: str | Path) -> None:
        payload = {
            "name": self.name,
            "value_type": self.value_type,
            "endian": self.endian,
            "epsilon": self.epsilon,
            "scan_size": self.last_scan_size,
            "compare": self.last_compare,
            "hits": [
                {
                    "address": hit.address,
                    "size": hit.size,
                    "value": hit.value.hex(),
                    "module": hit.module,
                    "rva": hit.rva,
                    "section": hit.section,
                }
                for hit in self.last_hits
            ],
        }
        Path(path).write_text(json.dumps(payload, indent=2), encoding="utf-8")

    def load(self, path: str | Path) -> list[SearchHit]:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        self.value_type = payload.get("value_type")
        self.endian = payload.get("endian") or "little"
        self.epsilon = float(payload.get("epsilon") or 0.0)
        self.last_scan_size = int(payload.get("scan_size") or 0)
        self.last_compare = payload.get("compare") or "eq"
        hits: list[SearchHit] = []
        for item in payload.get("hits") or []:
            address = int(item["address"])
            size = int(item.get("size") or self.last_scan_size or 1)
            raw = bytes.fromhex(item.get("value") or "")
            try:
                current = self.memory.read(address, size, lift_guards=False)
            except Exception:
                current = raw
            hit = self.memory.make_hit(address, current)
            hits.append(hit)
        self.store(hits, value_type=self.value_type, scan_size=self.last_scan_size or 1)
        return hits
