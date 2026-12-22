from __future__ import annotations

import asyncio
import bisect
import ctypes
import ctypes.wintypes
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Iterable, Iterator

from phantomlilith.api import kernel32
from phantomlilith.defines import MemoryProtection, MemoryState, PAGE_SIZE
from phantomlilith.errors import Win32Error, check_bool
from phantomlilith.log import logger
from phantomlilith.structs.memory import MEMORY_BASIC_INFORMATION

SEARCH_CHUNK = 256 * 1024
PARALLEL_SEARCH_BYTES = 64 * 1024 * 1024
MAX_USER_ADDRESS = 0x00007FFFFFFEFFFF

_READABLE_PROTECT = (
    MemoryProtection.PAGE_READONLY
    | MemoryProtection.PAGE_READWRITE
    | MemoryProtection.PAGE_WRITECOPY
    | MemoryProtection.PAGE_EXECUTE_READ
    | MemoryProtection.PAGE_EXECUTE_READWRITE
    | MemoryProtection.PAGE_EXECUTE_WRITECOPY
)
_PROTECT_MASK = 0xFF


@dataclass
class MemoryRegion:
    base: int
    allocation_base: int
    size: int
    state: int
    protect: int
    allocation_protect: int
    type: int

    @property
    def committed(self) -> bool:
        return self.state == MemoryState.MEM_COMMIT

    @property
    def executable(self) -> bool:
        exec_flags = (
            MemoryProtection.PAGE_EXECUTE
            | MemoryProtection.PAGE_EXECUTE_READ
            | MemoryProtection.PAGE_EXECUTE_READWRITE
            | MemoryProtection.PAGE_EXECUTE_WRITECOPY
        )
        return bool(self.protect & exec_flags)

    @property
    def writable(self) -> bool:
        write_flags = (
            MemoryProtection.PAGE_READWRITE
            | MemoryProtection.PAGE_WRITECOPY
            | MemoryProtection.PAGE_EXECUTE_READWRITE
            | MemoryProtection.PAGE_EXECUTE_WRITECOPY
        )
        return bool(self.protect & write_flags)

    @property
    def readable(self) -> bool:
        return bool((self.protect & _PROTECT_MASK) & _READABLE_PROTECT)

    @property
    def guarded(self) -> bool:
        return bool(self.protect & MemoryProtection.PAGE_GUARD)

    def contains(self, address: int) -> bool:
        return self.base <= address < self.base + self.size

    def __repr__(self) -> str:
        return (
            f"MemoryRegion(base=0x{self.base:X}, size=0x{self.size:X}, "
            f"protect=0x{self.protect:X}, state=0x{self.state:X})"
        )


@dataclass
class PatchHistory:
    original_spans: list[tuple[int, bytes]] = field(default_factory=list)
    log: list[tuple[int, bytes]] = field(default_factory=list)

    @property
    def original(self) -> dict[int, int]:
        values: dict[int, int] = {}
        for address, data in self.original_spans:
            for index, value in enumerate(data):
                values[address + index] = value
        return values

    def remember(self, address: int, before: bytes) -> None:
        if not before:
            return
        self.log.append((address, before))
        self._merge_original(address, before)

    def original_bytes(self, address: int, size: int) -> bytes | None:
        if size <= 0:
            return b""
        end = address + size
        collected = bytearray()
        cursor = address
        for start, data in self.original_spans:
            span_end = start + len(data)
            if span_end <= cursor:
                continue
            if start > cursor:
                return None
            take_from = cursor - start
            take = min(span_end, end) - cursor
            collected.extend(data[take_from : take_from + take])
            cursor += take
            if cursor >= end:
                return bytes(collected)
        return None

    def clear(self) -> None:
        self.original_spans.clear()
        self.log.clear()

    def _merge_original(self, address: int, before: bytes) -> None:
        missing = bytearray()
        run_start: int | None = None
        known = self.original
        for index, value in enumerate(before):
            current = address + index
            if current in known:
                if run_start is not None:
                    self._insert_span(run_start, bytes(missing))
                    missing.clear()
                    run_start = None
                continue
            if run_start is None:
                run_start = current
            missing.append(value)
        if run_start is not None:
            self._insert_span(run_start, bytes(missing))

    def _insert_span(self, address: int, data: bytes) -> None:
        if not data:
            return
        spans = self.original_spans
        spans.append((address, data))
        spans.sort(key=lambda item: item[0])
        merged: list[tuple[int, bytes]] = []
        for start, blob in spans:
            if not merged:
                merged.append((start, blob))
                continue
            prev_start, prev_blob = merged[-1]
            prev_end = prev_start + len(prev_blob)
            if start <= prev_end:
                extra_from = max(0, prev_end - start)
                if extra_from < len(blob):
                    merged[-1] = (prev_start, prev_blob + blob[extra_from:])
            else:
                merged.append((start, blob))
        self.original_spans = merged


def parse_aob(pattern: str) -> tuple[bytes, bytes]:
    text = pattern.strip().replace(",", " ")
    if not text:
        raise ValueError("empty AOB pattern")
    if " " not in text and "?" not in text and len(text) % 2 == 0 and all(
        ch in "0123456789abcdefABCDEF" for ch in text
    ):
        raw = bytes.fromhex(text)
        return raw, b"\xff" * len(raw)
    parts = [part for part in text.split() if part]
    values = bytearray()
    mask = bytearray()
    for part in parts:
        token = part.strip()
        if token in {"?", "??"}:
            values.append(0)
            mask.append(0)
            continue
        if len(token) != 2:
            raise ValueError(f"invalid AOB token: {part}")
        if token[0] == "?" or token[1] == "?":
            values.append(0)
            mask.append(0)
            continue
        values.append(int(token, 16))
        mask.append(0xFF)
    if not values:
        raise ValueError("empty AOB pattern")
    return bytes(values), bytes(mask)


class MemoryMap:
    def __init__(self, process_handle_getter) -> None:
        self._handle_getter = process_handle_getter
        self.regions: list[MemoryRegion] = []
        self.history = PatchHistory()
        self._bases: list[int] = []
        self._dirty = True
        self._lock = threading.RLock()
        self._read_buf = None
        self._read_buf_size = 0
        self._write_buf = None
        self._write_buf_size = 0
        self.last_hits: list[int] = []
        self.last_values: dict[int, bytes] = {}
        self.last_scan_size = 0

    @property
    def handle(self) -> int:
        return int(self._handle_getter())

    def invalidate(self) -> None:
        with self._lock:
            self._dirty = True

    def refresh(self) -> list[MemoryRegion]:
        with self._lock:
            regions: list[MemoryRegion] = []
            address = 0
            info = MEMORY_BASIC_INFORMATION()
            query = kernel32.kernel32.VirtualQueryEx
            handle = self.handle
            info_size = ctypes.sizeof(info)
            while address < MAX_USER_ADDRESS:
                result = query(
                    handle,
                    ctypes.c_void_p(address),
                    ctypes.byref(info),
                    info_size,
                )
                if not result:
                    break
                base = int(info.BaseAddress or 0)
                size = int(info.RegionSize or 0)
                if size == 0:
                    break
                regions.append(
                    MemoryRegion(
                        base=base,
                        allocation_base=int(info.AllocationBase or 0),
                        size=size,
                        state=int(info.State),
                        protect=int(info.Protect),
                        allocation_protect=int(info.AllocationProtect),
                        type=int(info.Type),
                    )
                )
                next_address = base + size
                if next_address <= address:
                    break
                address = next_address
            self.regions = regions
            self._bases = [region.base for region in regions]
            self._dirty = False
            return regions

    def region_at(self, address: int) -> MemoryRegion | None:
        with self._lock:
            if self._dirty or not self.regions:
                self.refresh()
            index = bisect.bisect_right(self._bases, address) - 1
            if index < 0:
                return None
            region = self.regions[index]
            if region.contains(address):
                return region
            return None

    def _pages(self, address: int, size: int) -> list[int]:
        if size <= 0:
            return [self.page_align(address)]
        start = self.page_align(address)
        end = self.page_align(address + size - 1)
        pages = []
        current = start
        while current <= end:
            pages.append(current)
            current += PAGE_SIZE
        return pages

    def _cached_protect(self, address: int) -> int | None:
        region = self.region_at(address)
        if region is None:
            return None
        return region.protect

    def _lift_guards(self, address: int, size: int) -> list[tuple[int, int]]:
        restored: list[tuple[int, int]] = []
        seen: set[int] = set()
        for page in self._pages(address, size):
            if page in seen:
                continue
            seen.add(page)
            protect = self._cached_protect(page)
            if protect is None or not (protect & MemoryProtection.PAGE_GUARD):
                if protect is not None:
                    continue
                try:
                    region = self.query(page)
                except Win32Error:
                    continue
                protect = region.protect
                if not (protect & MemoryProtection.PAGE_GUARD):
                    continue
            base = protect & ~MemoryProtection.PAGE_GUARD
            self.protect(page, PAGE_SIZE, base)
            restored.append((page, protect))
        return restored

    def _restore_guards(self, restored: list[tuple[int, int]]) -> None:
        for page, protect in restored:
            try:
                self.protect(page, PAGE_SIZE, protect)
            except Win32Error as exc:
                logger.debug("failed to restore guard at 0x%X: %s", page, exc)

    def query(self, address: int) -> MemoryRegion:
        info = MEMORY_BASIC_INFORMATION()
        result = kernel32.kernel32.VirtualQueryEx(
            self.handle,
            ctypes.c_void_p(address),
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if result < ctypes.sizeof(info):
            raise Win32Error.from_last_error("VirtualQueryEx")
        return MemoryRegion(
            base=int(info.BaseAddress or 0),
            allocation_base=int(info.AllocationBase or 0),
            size=int(info.RegionSize or 0),
            state=int(info.State),
            protect=int(info.Protect),
            allocation_protect=int(info.AllocationProtect),
            type=int(info.Type),
        )

    def _ensure_read_buffer(self, size: int):
        if self._read_buf is None or self._read_buf_size < size:
            alloc = max(size, self._read_buf_size * 2 if self._read_buf_size else 0, PAGE_SIZE)
            self._read_buf = (ctypes.c_char * alloc)()
            self._read_buf_size = alloc
        return self._read_buf

    def _ensure_write_buffer(self, data: bytes):
        size = len(data)
        if self._write_buf is None or self._write_buf_size < size:
            alloc = max(size, self._write_buf_size * 2 if self._write_buf_size else 0, PAGE_SIZE)
            self._write_buf = (ctypes.c_char * alloc)()
            self._write_buf_size = alloc
        ctypes.memmove(self._write_buf, data, size)
        return self._write_buf

    def _rpm(self, address: int, size: int) -> bytes | None:
        buf = self._ensure_read_buffer(size)
        read = ctypes.c_size_t(0)
        ok = kernel32.kernel32.ReadProcessMemory(
            self.handle,
            ctypes.c_void_p(address),
            buf,
            size,
            ctypes.byref(read),
        )
        if not ok and read.value == 0:
            return None
        return bytes(buf[: read.value])

    def _rpm_unlocked_copy(self, address: int, size: int) -> bytes | None:
        buf = (ctypes.c_char * size)()
        read = ctypes.c_size_t(0)
        ok = kernel32.kernel32.ReadProcessMemory(
            self.handle,
            ctypes.c_void_p(address),
            buf,
            size,
            ctypes.byref(read),
        )
        if not ok and read.value == 0:
            return None
        return bytes(buf[: read.value])

    def read(self, address: int, size: int, *, lift_guards: bool = True) -> bytes:
        if size < 0:
            raise ValueError("size must be >= 0")
        if size == 0:
            return b""
        with self._lock:
            lifted: list[tuple[int, int]] = []
            if lift_guards:
                lifted = self._lift_guards(address, size)
            try:
                data = self._rpm(address, size)
                if data is None and lift_guards:
                    self.invalidate()
                    extra = self._lift_guards(address, size)
                    lifted.extend(extra)
                    data = self._rpm(address, size)
                if data is None:
                    raise Win32Error.from_last_error("ReadProcessMemory")
                return data
            finally:
                if lifted:
                    self._restore_guards(lifted)

    def write(self, address: int, data: bytes, *, record: bool = True) -> int:
        if not data:
            return 0
        before = b""
        if record:
            before = self.read(address, len(data))
        with self._lock:
            lifted = self._lift_guards(address, len(data))
            try:
                written = ctypes.c_size_t(0)
                buf = self._ensure_write_buffer(data)
                ok = kernel32.kernel32.WriteProcessMemory(
                    self.handle,
                    ctypes.c_void_p(address),
                    buf,
                    len(data),
                    ctypes.byref(written),
                )
                if not ok:
                    raise Win32Error.from_last_error("WriteProcessMemory")
                if record:
                    self.history.remember(address, before)
                return int(written.value)
            finally:
                self._restore_guards(lifted)

    def protect(self, address: int, size: int, new_protect: int) -> int:
        old = ctypes.wintypes.DWORD()
        check_bool(
            kernel32.kernel32.VirtualProtectEx(
                self.handle,
                ctypes.c_void_p(address),
                size,
                new_protect,
                ctypes.byref(old),
            ),
            "VirtualProtectEx",
        )
        self.invalidate()
        return int(old.value)

    def flush(self, address: int, size: int) -> None:
        check_bool(
            kernel32.kernel32.FlushInstructionCache(
                self.handle, ctypes.c_void_p(address), size
            ),
            "FlushInstructionCache",
        )

    def _normalize_pattern(
        self,
        pattern: bytes | str,
        mask: bytes | None,
        regex: bool,
    ) -> tuple[bytes, bytes | None, re.Pattern[bytes] | None]:
        compiled = None
        if isinstance(pattern, str):
            if regex:
                compiled = re.compile(pattern.encode("latin1"))
                return compiled.pattern, None, compiled
            parsed, parsed_mask = parse_aob(pattern)
            return parsed, mask or parsed_mask, None
        if regex:
            compiled = re.compile(pattern)
            return pattern, None, compiled
        if mask is not None and len(mask) != len(pattern):
            raise ValueError("mask length must match pattern length")
        return pattern, mask, None

    def _iter_scan_regions(
        self,
        *,
        start: int | None,
        size: int | None,
        committed_only: bool,
        readable_only: bool,
        writable: bool,
        executable: bool,
        refresh: bool,
    ) -> list[MemoryRegion]:
        if refresh or self._dirty or not self.regions:
            self.refresh()
        range_start = 0 if start is None else int(start)
        range_end = MAX_USER_ADDRESS if size is None else range_start + int(size)
        selected: list[MemoryRegion] = []
        for region in self.regions:
            region_end = region.base + region.size
            if region_end <= range_start or region.base >= range_end:
                continue
            if committed_only and not region.committed:
                continue
            if region.guarded:
                continue
            if readable_only and not region.readable:
                continue
            if writable and not region.writable:
                continue
            if executable and not region.executable:
                continue
            selected.append(region)
        return selected

    def _read_for_scan(self, address: int, size: int) -> bytes | None:
        data = self._rpm_unlocked_copy(address, size)
        if data is not None:
            return data
        collected = bytearray()
        offset = 0
        while offset < size:
            page_left = PAGE_SIZE - ((address + offset) % PAGE_SIZE)
            chunk = min(page_left, size - offset)
            page = self._rpm_unlocked_copy(address + offset, chunk)
            if page:
                collected.extend(page)
            elif collected:
                break
            else:
                return None
            offset += chunk
        return bytes(collected) if collected else None

    def _scan_region(
        self,
        region: MemoryRegion,
        *,
        range_start: int,
        range_end: int,
        pattern: bytes,
        mask: bytes | None,
        compiled: re.Pattern[bytes] | None,
        max_hits: int | None,
    ) -> list[int]:
        scan_start = max(region.base, range_start)
        scan_end = min(region.base + region.size, range_end)
        if scan_end <= scan_start:
            return []
        hits: list[int] = []
        overlap = max(len(pattern) - 1, 0) if compiled is None else 64
        match_len = 1 if compiled is not None else max(len(pattern), 1)
        offset = scan_start
        carry = b""
        carry_base = scan_start
        while offset < scan_end:
            chunk = min(SEARCH_CHUNK, scan_end - offset)
            blob = self._read_for_scan(offset, chunk)
            if not blob:
                carry = b""
                offset += chunk
                continue
            data = carry + blob
            base = carry_base if carry else offset
            found = self._find(data, pattern, base, compiled, mask)
            for hit in found:
                if hit < scan_start:
                    continue
                if carry and hit + match_len <= offset:
                    continue
                if compiled is None and hit + len(pattern) > scan_end:
                    continue
                hits.append(hit)
                if max_hits is not None and len(hits) >= max_hits:
                    return hits
            if overlap and len(blob) >= overlap:
                carry = blob[-overlap:]
                carry_base = offset + len(blob) - overlap
            else:
                carry = blob if overlap else b""
                carry_base = offset
            offset += len(blob)
            if len(blob) < chunk:
                break
        return hits

    def search(
        self,
        pattern: bytes | str,
        *,
        start: int | None = None,
        size: int | None = None,
        regex: bool = False,
        committed_only: bool = True,
        max_hits: int | None = None,
        refresh: bool = True,
        readable_only: bool = True,
        writable: bool = False,
        executable: bool = False,
        mask: bytes | None = None,
        parallel: bool | None = None,
        snapshot: bool = True,
    ) -> list[int]:
        pattern_bytes, pattern_mask, compiled = self._normalize_pattern(pattern, mask, regex)
        if not pattern_bytes and compiled is None:
            return []
        range_start = 0 if start is None else int(start)
        if size is None:
            range_end = MAX_USER_ADDRESS
        else:
            range_end = range_start + int(size)

        if start is not None and size is not None and not refresh:
            regions = [
                MemoryRegion(
                    base=range_start,
                    allocation_base=range_start,
                    size=int(size),
                    state=MemoryState.MEM_COMMIT,
                    protect=MemoryProtection.PAGE_READWRITE,
                    allocation_protect=MemoryProtection.PAGE_READWRITE,
                    type=0,
                )
            ]
        else:
            regions = self._iter_scan_regions(
                start=range_start,
                size=None if size is None and start is None else (range_end - range_start),
                committed_only=committed_only,
                readable_only=readable_only,
                writable=writable,
                executable=executable,
                refresh=refresh,
            )
            if start is not None and size is not None and not regions:
                regions = [
                    MemoryRegion(
                        base=range_start,
                        allocation_base=range_start,
                        size=int(size),
                        state=MemoryState.MEM_COMMIT,
                        protect=MemoryProtection.PAGE_READWRITE,
                        allocation_protect=MemoryProtection.PAGE_READWRITE,
                        type=0,
                    )
                ]

        total = sum(max(0, min(region.base + region.size, range_end) - max(region.base, range_start)) for region in regions)
        use_parallel = parallel if parallel is not None else total >= PARALLEL_SEARCH_BYTES
        hits: list[int] = []
        if use_parallel and len(regions) > 1:
            workers = min(8, len(regions))

            def scan(region: MemoryRegion) -> list[int]:
                return self._scan_region(
                    region,
                    range_start=range_start,
                    range_end=range_end,
                    pattern=pattern_bytes,
                    mask=pattern_mask,
                    compiled=compiled,
                    max_hits=max_hits,
                )

            with ThreadPoolExecutor(max_workers=workers) as pool:
                for part in pool.map(scan, regions):
                    hits.extend(part)
                    if max_hits is not None and len(hits) >= max_hits:
                        hits = hits[:max_hits]
                        break
            hits.sort()
            if max_hits is not None:
                hits = hits[:max_hits]
        else:
            for region in regions:
                remain = None if max_hits is None else max_hits - len(hits)
                if remain is not None and remain <= 0:
                    break
                hits.extend(
                    self._scan_region(
                        region,
                        range_start=range_start,
                        range_end=range_end,
                        pattern=pattern_bytes,
                        mask=pattern_mask,
                        compiled=compiled,
                        max_hits=remain,
                    )
                )
        if snapshot:
            self._store_snapshot(hits, pattern_bytes, compiled)
        else:
            self.last_hits = list(hits)
        return hits

    def search_iter(self, pattern: bytes | str, **kwargs) -> Iterator[int]:
        for address in self.search(pattern, **kwargs):
            yield address

    async def search_async(self, pattern: bytes | str, **kwargs) -> list[int]:
        return await asyncio.to_thread(self.search, pattern, **kwargs)

    def _store_snapshot(
        self,
        hits: list[int],
        pattern: bytes,
        compiled: re.Pattern[bytes] | None,
    ) -> None:
        scan_size = 1 if compiled is not None else max(len(pattern), 1)
        values: dict[int, bytes] = {}
        for address in hits:
            try:
                values[address] = self.read(address, scan_size, lift_guards=False)
            except Win32Error:
                continue
        self.last_hits = list(hits)
        self.last_values = values
        self.last_scan_size = scan_size

    def rescan(
        self,
        hits: Iterable[int] | None = None,
        *,
        value: bytes | str | int | None = None,
        size: int | None = None,
        compare: str = "eq",
        snapshot: bool = True,
    ) -> list[int]:
        addresses = list(self.last_hits if hits is None else hits)
        width = size or self.last_scan_size or (len(value) if isinstance(value, (bytes, str)) else 1)
        if isinstance(value, str):
            expect, _mask = parse_aob(value) if any(ch in value for ch in "? ") else (value.encode("latin1"), None)
            width = size or len(expect)
        elif isinstance(value, int):
            expect = int(value).to_bytes(width, "little", signed=False)
        elif isinstance(value, bytes):
            expect = value
            width = size or len(value)
        else:
            expect = None
        kept: list[int] = []
        new_values: dict[int, bytes] = {}
        for address in addresses:
            try:
                current = self.read(address, width, lift_guards=False)
            except Win32Error:
                continue
            previous = self.last_values.get(address)
            if not self._compare_value(current, previous, expect, compare):
                continue
            kept.append(address)
            new_values[address] = current
        self.last_hits = kept
        if snapshot:
            self.last_values = new_values
            self.last_scan_size = width
        return kept

    @staticmethod
    def _compare_value(
        current: bytes,
        previous: bytes | None,
        expect: bytes | None,
        compare: str,
    ) -> bool:
        if compare == "eq":
            return expect is not None and current == expect
        if compare == "ne":
            return expect is None or current != expect
        if previous is None:
            return False
        if compare == "changed":
            return current != previous
        if compare == "unchanged":
            return current == previous
        current_n = int.from_bytes(current, "little")
        previous_n = int.from_bytes(previous, "little")
        if compare == "increased":
            return current_n > previous_n
        if compare == "decreased":
            return current_n < previous_n
        raise ValueError(f"unsupported compare mode: {compare}")

    def undo_all(self) -> None:
        logger.debug("undo_all %s spans", len(self.history.original_spans))
        for address, data in self.history.original_spans:
            try:
                self.write(address, data, record=False)
            except Win32Error as exc:
                logger.debug("undo failed at 0x%X: %s", address, exc)
        self.history.clear()

    def page_align(self, address: int) -> int:
        return address & ~(PAGE_SIZE - 1)

    @staticmethod
    def _find(
        blob: bytes,
        pattern: bytes,
        base: int,
        compiled: re.Pattern[bytes] | None,
        mask: bytes | None = None,
    ) -> list[int]:
        if compiled is not None:
            return [match.start() + base for match in compiled.finditer(blob)]
        if mask is not None and any(byte != 0xFF for byte in mask):
            return MemoryMap._find_masked(blob, pattern, mask, base)
        hits = []
        start = 0
        if not pattern:
            return hits
        while True:
            index = blob.find(pattern, start)
            if index < 0:
                break
            hits.append(base + index)
            start = index + 1
        return hits

    @staticmethod
    def _find_masked(blob: bytes, pattern: bytes, mask: bytes, base: int) -> list[int]:
        hits: list[int] = []
        plen = len(pattern)
        if plen == 0 or len(blob) < plen:
            return hits
        anchor = next((i for i, bit in enumerate(mask) if bit == 0xFF), None)
        limit = len(blob) - plen + 1
        if anchor is None:
            return [base + index for index in range(limit)]
        needle = pattern[anchor]
        start = 0
        while True:
            found = blob.find(bytes([needle]), start + anchor, len(blob) - (plen - anchor - 1))
            if found < 0:
                break
            index = found - anchor
            window = blob[index : index + plen]
            if all((window[i] & mask[i]) == (pattern[i] & mask[i]) for i in range(plen)):
                hits.append(base + index)
            start = index + 1
        return hits
