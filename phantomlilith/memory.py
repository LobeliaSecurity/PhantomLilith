from __future__ import annotations

import asyncio
import bisect
import ctypes
import ctypes.wintypes
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Callable, Iterable, Iterator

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
        high, low = token[0], token[1]
        if high != "?" and high not in "0123456789abcdefABCDEF":
            raise ValueError(f"invalid AOB token: {part}")
        if low != "?" and low not in "0123456789abcdefABCDEF":
            raise ValueError(f"invalid AOB token: {part}")
        value = 0
        bits = 0
        if high != "?":
            value |= int(high, 16) << 4
            bits |= 0xF0
        if low != "?":
            value |= int(low, 16)
            bits |= 0x0F
        values.append(value)
        mask.append(bits)
    if not values:
        raise ValueError("empty AOB pattern")
    return bytes(values), bytes(mask)


class MemoryMap:
    def __init__(self, process_handle_getter) -> None:
        self._handle_getter = process_handle_getter
        self._process = None
        self.regions: list[MemoryRegion] = []
        self.history = PatchHistory()
        self._bases: list[int] = []
        self._dirty = True
        self._lock = threading.RLock()
        self._read_buf = None
        self._read_buf_size = 0
        self._write_buf = None
        self._write_buf_size = 0
        from phantomlilith.scan import ScanSession

        self._sessions: dict[str, ScanSession] = {}
        self._scan = ScanSession(self, "default")
        self._sessions["default"] = self._scan

    def bind_process(self, process) -> None:
        self._process = process

    def session(self, name: str = "default"):
        current = self._sessions.get(name)
        if current is None:
            from phantomlilith.scan import ScanSession

            current = ScanSession(self, name)
            self._sessions[name] = current
        return current

    @property
    def last_hits(self):
        return self._scan.last_hits

    @last_hits.setter
    def last_hits(self, value) -> None:
        self._scan.last_hits = list(value)

    @property
    def last_values(self) -> dict[int, bytes]:
        return self._scan.last_values

    @last_values.setter
    def last_values(self, value: dict[int, bytes]) -> None:
        self._scan.last_values = dict(value)

    @property
    def last_scan_size(self) -> int:
        return self._scan.last_scan_size

    @last_scan_size.setter
    def last_scan_size(self, value: int) -> None:
        self._scan.last_scan_size = int(value)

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
            max_address = 0x7FFEFFFF if getattr(self._process, "wow64", False) else MAX_USER_ADDRESS
            while address < max_address:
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

    def _module_map(self) -> dict[str, object]:
        process = self._process
        if process is None:
            return {}
        try:
            return process.modules
        except Exception:
            return {}

    def _clip_region(self, region: MemoryRegion, start: int, end: int) -> MemoryRegion | None:
        clip_start = max(region.base, start)
        clip_end = min(region.base + region.size, end)
        if clip_end <= clip_start:
            return None
        return MemoryRegion(
            base=clip_start,
            allocation_base=region.allocation_base,
            size=clip_end - clip_start,
            state=region.state,
            protect=region.protect,
            allocation_protect=region.allocation_protect,
            type=region.type,
        )

    def _scope_windows(
        self,
        *,
        module: str | None,
        section: str | None,
        stack: bool,
        heap: bool,
    ) -> list[tuple[int, int]] | None:
        windows: list[tuple[int, int]] = []
        scoped = False
        if module or section:
            scoped = True
            modules = self._module_map()
            names = [module.lower()] if module else list(modules)
            for name in names:
                item = modules.get(name) if module else modules.get(name)
                if item is None and module:
                    item = modules.get(module.lower())
                if item is None:
                    continue
                if section:
                    try:
                        sections = item.pe().sections
                    except Exception:
                        sections = []
                    wanted = section.lower()
                    for entry in sections:
                        if entry.name.lower() != wanted:
                            continue
                        start = item.base + int(entry.virtual_address)
                        size = max(int(entry.virtual_size), int(entry.raw_size), 1)
                        windows.append((start, start + size))
                else:
                    windows.append((item.base, item.base + max(int(item.size), 1)))
        if stack:
            scoped = True
            process = self._process
            if process is not None:
                if not process.threads:
                    process.refresh_threads()
                for thread in list(process.threads.values()):
                    try:
                        base = thread.teb.stack_base
                        limit = thread.teb.stack_limit
                    except Exception:
                        continue
                    low, high = (limit, base) if limit < base else (base, limit)
                    if high > low:
                        windows.append((low, high))
        if heap:
            scoped = True
            process = self._process
            if process is not None:
                try:
                    for address, size in kernel32.enum_process_heaps(process.pid):
                        if size:
                            windows.append((address, address + size))
                        else:
                            region = self.region_at(address)
                            if region is not None:
                                windows.append((region.base, region.base + region.size))
                except Exception as exc:
                    logger.debug("heap enumeration failed: %s", exc)
        if not scoped:
            return None
        return windows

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
        mem_type: str | None = None,
        module: str | None = None,
        section: str | None = None,
        stack: bool = False,
        heap: bool = False,
    ) -> list[MemoryRegion]:
        if refresh or self._dirty or not self.regions:
            self.refresh()
        range_start = 0 if start is None else int(start)
        range_end = MAX_USER_ADDRESS if size is None else range_start + int(size)
        type_flag = {
            "image": MemoryState.MEM_IMAGE,
            "private": MemoryState.MEM_PRIVATE,
            "mapped": MemoryState.MEM_MAPPED,
        }.get((mem_type or "").lower())
        windows = self._scope_windows(module=module, section=section, stack=stack, heap=heap)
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
            if type_flag is not None and region.type != type_flag:
                continue
            clipped = self._clip_region(region, range_start, range_end)
            if clipped is None:
                continue
            if windows is None:
                selected.append(clipped)
                continue
            for win_start, win_end in windows:
                piece = self._clip_region(clipped, win_start, win_end)
                if piece is not None:
                    selected.append(piece)
        selected.sort(key=lambda item: item.base)
        return self._merge_adjacent(selected)

    def _merge_adjacent(self, regions: list[MemoryRegion]) -> list[MemoryRegion]:
        if not regions:
            return regions
        merged = [regions[0]]
        for region in regions[1:]:
            last = merged[-1]
            if (
                last.base + last.size == region.base
                and last.protect == region.protect
                and last.state == region.state
                and last.type == region.type
            ):
                merged[-1] = MemoryRegion(
                    base=last.base,
                    allocation_base=last.allocation_base,
                    size=last.size + region.size,
                    state=last.state,
                    protect=last.protect,
                    allocation_protect=last.allocation_protect,
                    type=last.type,
                )
            else:
                merged.append(region)
        return merged

    def _read_for_scan(self, address: int, size: int) -> bytes | None:
        data = self._rpm_unlocked_copy(address, size)
        if data is not None:
            return data
        collected = bytearray()
        offset = 0
        fallback = min(size, 64 * 1024)
        while offset < size:
            chunk = min(fallback, size - offset)
            piece = self._rpm_unlocked_copy(address + offset, chunk)
            if piece and len(piece) == chunk:
                collected.extend(piece)
                offset += chunk
                continue
            page_left = PAGE_SIZE - ((address + offset) % PAGE_SIZE)
            page_chunk = min(page_left, size - offset)
            page = self._rpm_unlocked_copy(address + offset, page_chunk)
            if page:
                collected.extend(page)
                offset += len(page)
            elif collected:
                break
            else:
                return None
        return bytes(collected) if collected else None

    def _cancelled(self, cancel) -> bool:
        if cancel is None:
            return False
        if hasattr(cancel, "is_set"):
            return bool(cancel.is_set())
        if callable(cancel):
            return bool(cancel())
        return bool(cancel)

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
        align: int | None = None,
        overlap: bool = True,
        cancel=None,
    ) -> list[int]:
        scan_start = max(region.base, range_start)
        scan_end = min(region.base + region.size, range_end)
        if scan_end <= scan_start:
            return []
        hits: list[int] = []
        step_overlap = max(len(pattern) - 1, 0) if compiled is None else 64
        match_len = 1 if compiled is not None else max(len(pattern), 1)
        offset = scan_start
        carry = b""
        carry_base = scan_start
        last_kept = None
        while offset < scan_end:
            if self._cancelled(cancel):
                break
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
                if align and (hit % align) != 0:
                    continue
                if not overlap and last_kept is not None and hit < last_kept + match_len:
                    continue
                hits.append(hit)
                last_kept = hit
                if max_hits is not None and len(hits) >= max_hits:
                    return hits
            if step_overlap and len(blob) >= step_overlap:
                carry = blob[-step_overlap:]
                carry_base = offset + len(blob) - step_overlap
            else:
                carry = blob if step_overlap else b""
                carry_base = offset
            offset += len(blob)
            if len(blob) < chunk:
                break
        return hits

    def make_hit(self, address: int, value: bytes, region: MemoryRegion | None = None):
        from phantomlilith.scan import SearchHit

        region = region or self.region_at(address)
        module_name = None
        rva = None
        section_name = None
        for module in self._module_map().values():
            if module.base <= address < module.base + max(int(module.size), 1):
                module_name = module.name
                rva = address - module.base
                try:
                    for entry in module.pe().sections:
                        start = module.base + int(entry.virtual_address)
                        size = max(int(entry.virtual_size), int(entry.raw_size), 1)
                        if start <= address < start + size:
                            section_name = entry.name
                            break
                except Exception:
                    pass
                break
        return SearchHit(
            address=address,
            size=len(value),
            value=value,
            region=region,
            module=module_name,
            rva=rva,
            section=section_name,
        )

    def _hits_from_addresses(self, addresses: list[int], scan_size: int) -> list:
        hits = []
        for address in addresses:
            try:
                value = self.read(address, scan_size, lift_guards=False)
            except Win32Error:
                continue
            hits.append(self.make_hit(address, value))
        return hits

    def _suspend_for_scan(self, enabled: bool) -> list:
        if not enabled or self._process is None:
            return []
        held = []
        if not self._process.threads:
            try:
                self._process.refresh_threads()
            except Exception:
                return []
        for thread in list(self._process.threads.values()):
            try:
                thread.suspend()
                held.append(thread)
            except Exception as exc:
                logger.debug("suspend failed for %s: %s", thread.tid, exc)
        return held

    def _resume_after_scan(self, held: list) -> None:
        for thread in held:
            try:
                thread.resume()
            except Exception as exc:
                logger.debug("resume failed for %s: %s", thread.tid, exc)

    def _select_regions(self, *, start, size, refresh, committed_only, readable_only, writable, executable, mem_type, module, section, stack, heap):
        range_start = 0 if start is None else int(start)
        range_end = MAX_USER_ADDRESS if size is None else range_start + int(size)
        if start is not None and size is not None and not refresh and not any([module, section, stack, heap, mem_type]):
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
                mem_type=mem_type,
                module=module,
                section=section,
                stack=stack,
                heap=heap,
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
        return regions, range_start, range_end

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
        module: str | None = None,
        section: str | None = None,
        mem_type: str | None = None,
        stack: bool = False,
        heap: bool = False,
        align: int | None = None,
        overlap: bool = True,
        progress: Callable[[int, int], None] | None = None,
        cancel=None,
        suspend_threads: bool = False,
        session=None,
        value_type: str | None = None,
    ):
        scan = session or self._scan
        pattern_bytes, pattern_mask, compiled = self._normalize_pattern(pattern, mask, regex)
        if not pattern_bytes and compiled is None:
            return []
        regions, range_start, range_end = self._select_regions(
            start=start,
            size=size,
            refresh=refresh,
            committed_only=committed_only,
            readable_only=readable_only,
            writable=writable,
            executable=executable,
            mem_type=mem_type,
            module=module,
            section=section,
            stack=stack,
            heap=heap,
        )
        total = sum(max(0, min(region.base + region.size, range_end) - max(region.base, range_start)) for region in regions)
        use_parallel = parallel if parallel is not None else total >= PARALLEL_SEARCH_BYTES
        if max_hits is not None:
            use_parallel = False
        addresses: list[int] = []
        scanned = 0
        held = self._suspend_for_scan(suspend_threads)
        try:
            if use_parallel and len(regions) > 1:
                workers = min(8, len(regions))

                def scan_region(region: MemoryRegion) -> list[int]:
                    return self._scan_region(
                        region,
                        range_start=range_start,
                        range_end=range_end,
                        pattern=pattern_bytes,
                        mask=pattern_mask,
                        compiled=compiled,
                        max_hits=None,
                        align=align,
                        overlap=overlap,
                        cancel=cancel,
                    )

                with ThreadPoolExecutor(max_workers=workers) as pool:
                    for region, part in zip(regions, pool.map(scan_region, regions)):
                        addresses.extend(part)
                        scanned += region.size
                        if progress:
                            progress(min(scanned, total), total)
                        if self._cancelled(cancel):
                            break
                addresses.sort()
            else:
                for region in regions:
                    remain = None if max_hits is None else max_hits - len(addresses)
                    if remain is not None and remain <= 0:
                        break
                    if self._cancelled(cancel):
                        break
                    addresses.extend(
                        self._scan_region(
                            region,
                            range_start=range_start,
                            range_end=range_end,
                            pattern=pattern_bytes,
                            mask=pattern_mask,
                            compiled=compiled,
                            max_hits=remain,
                            align=align,
                            overlap=overlap,
                            cancel=cancel,
                        )
                    )
                    scanned += region.size
                    if progress:
                        progress(min(scanned, total), total)
        finally:
            self._resume_after_scan(held)
        scan_size = 1 if compiled is not None else max(len(pattern_bytes), 1)
        hits = self._hits_from_addresses(addresses, scan_size)
        if snapshot:
            scan.store(hits, value_type=value_type, scan_size=scan_size)
        else:
            scan.last_hits = list(hits)
        return hits

    def search_iter(self, pattern: bytes | str, **kwargs) -> Iterator:
        kwargs = dict(kwargs)
        kwargs["snapshot"] = False
        kwargs["parallel"] = False
        pattern_bytes, pattern_mask, compiled = self._normalize_pattern(
            pattern, kwargs.get("mask"), bool(kwargs.get("regex"))
        )
        regions, range_start, range_end = self._select_regions(
            start=kwargs.get("start"),
            size=kwargs.get("size"),
            refresh=kwargs.get("refresh", True),
            committed_only=kwargs.get("committed_only", True),
            readable_only=kwargs.get("readable_only", True),
            writable=kwargs.get("writable", False),
            executable=kwargs.get("executable", False),
            mem_type=kwargs.get("mem_type"),
            module=kwargs.get("module"),
            section=kwargs.get("section"),
            stack=kwargs.get("stack", False),
            heap=kwargs.get("heap", False),
        )
        scan_size = 1 if compiled is not None else max(len(pattern_bytes), 1)
        max_hits = kwargs.get("max_hits")
        yielded = 0
        collected = []
        for region in regions:
            remain = None if max_hits is None else max_hits - yielded
            if remain is not None and remain <= 0:
                break
            addresses = self._scan_region(
                region,
                range_start=range_start,
                range_end=range_end,
                pattern=pattern_bytes,
                mask=pattern_mask,
                compiled=compiled,
                max_hits=remain,
                align=kwargs.get("align"),
                overlap=kwargs.get("overlap", True),
                cancel=kwargs.get("cancel"),
            )
            for hit in self._hits_from_addresses(addresses, scan_size):
                collected.append(hit)
                yielded += 1
                yield hit
        scan = kwargs.get("session") or self._scan
        scan.store(collected, scan_size=scan_size)

    async def search_async(self, pattern: bytes | str, **kwargs):
        return await asyncio.to_thread(self.search, pattern, **kwargs)

    def search_value(
        self,
        value,
        *,
        type: str = "u32",
        endian: str = "little",
        epsilon: float = 0.0,
        session=None,
        **kwargs,
    ):
        from phantomlilith.scan import pack_value, value_width

        scan = session or self._scan
        scan.endian = endian
        scan.epsilon = epsilon
        scan.value_type = type
        pattern = pack_value(value, type, endian=endian)
        kwargs.setdefault("align", value_width(type) if type != "u8" else None)
        return self.search(pattern, session=scan, value_type=type, **kwargs)

    def search_string(self, text: str, *, encoding: str = "utf-8", session=None, **kwargs):
        pattern = text.encode(encoding)
        return self.search(pattern, session=session, **kwargs)

    def search_pointer(self, target: int, *, max_offset: int = 0, session=None, **kwargs):
        from phantomlilith.scan import pack_value

        kwargs.setdefault("align", 8)
        if max_offset <= 0:
            return self.search(pack_value(int(target), "ptr"), session=session, value_type="ptr", **kwargs)
        scan = session or self._scan
        regions, range_start, range_end = self._select_regions(
            start=kwargs.get("start"),
            size=kwargs.get("size"),
            refresh=kwargs.get("refresh", True),
            committed_only=kwargs.get("committed_only", True),
            readable_only=kwargs.get("readable_only", True),
            writable=kwargs.get("writable", False),
            executable=kwargs.get("executable", False),
            mem_type=kwargs.get("mem_type"),
            module=kwargs.get("module"),
            section=kwargs.get("section"),
            stack=kwargs.get("stack", False),
            heap=kwargs.get("heap", False),
        )
        hits = []
        max_hits = kwargs.get("max_hits")
        for region in regions:
            cursor = max(region.base, range_start)
            end = min(region.base + region.size, range_end)
            cursor += (8 - (cursor % 8)) % 8
            while cursor + 8 <= end:
                blob = self._read_for_scan(cursor, min(SEARCH_CHUNK, end - cursor))
                if not blob:
                    cursor += 8
                    continue
                limit = len(blob) - 7
                for offset in range(0, limit, 8):
                    pointer = int.from_bytes(blob[offset : offset + 8], "little")
                    if int(target) <= pointer <= int(target) + int(max_offset):
                        hits.append(self.make_hit(cursor + offset, blob[offset : offset + 8], region))
                        if max_hits is not None and len(hits) >= max_hits:
                            scan.store(hits, value_type="ptr", scan_size=8)
                            return hits
                cursor += max(len(blob) - 7, 8)
        scan.store(hits, value_type="ptr", scan_size=8)
        return hits

    def snapshot_unknown(
        self,
        *,
        type: str = "u32",
        endian: str = "little",
        session=None,
        max_hits: int | None = None,
        **kwargs,
    ):
        from phantomlilith.scan import value_width

        scan = session or self._scan
        width = value_width(type)
        scan.value_type = type
        scan.endian = endian
        regions, range_start, range_end = self._select_regions(
            start=kwargs.get("start"),
            size=kwargs.get("size"),
            refresh=kwargs.get("refresh", True),
            committed_only=kwargs.get("committed_only", True),
            readable_only=kwargs.get("readable_only", True),
            writable=kwargs.get("writable", True),
            executable=kwargs.get("executable", False),
            mem_type=kwargs.get("mem_type"),
            module=kwargs.get("module"),
            section=kwargs.get("section"),
            stack=kwargs.get("stack", False),
            heap=kwargs.get("heap", False),
        )
        hits = []
        align = kwargs.get("align") or width
        for region in regions:
            cursor = max(region.base, range_start)
            end = min(region.base + region.size, range_end)
            cursor += (align - (cursor % align)) % align
            while cursor + width <= end:
                blob = self._read_for_scan(cursor, min(SEARCH_CHUNK, end - cursor))
                if not blob:
                    cursor += align
                    continue
                offset = 0
                while offset + width <= len(blob):
                    hits.append(self.make_hit(cursor + offset, blob[offset : offset + width], region))
                    if max_hits is not None and len(hits) >= max_hits:
                        scan.store(hits, value_type=type, scan_size=width)
                        return hits
                    offset += align
                cursor += max(len(blob) - width + align, align)
        scan.store(hits, value_type=type, scan_size=width)
        return hits

    def search_encoded_string(
        self,
        text: str,
        *,
        encoding: str = "utf-8",
        session=None,
        max_hits: int | None = 64,
        **kwargs,
    ):
        raw = text.encode(encoding)
        found = []
        scan = session or self._scan
        for key in range(1, 256):
            xored = bytes(byte ^ key for byte in raw)
            added = bytes((byte + key) & 0xFF for byte in raw)
            remain = None if max_hits is None else max_hits - len(found)
            if remain is not None and remain <= 0:
                scan.store(found[:max_hits], scan_size=len(raw))
                return found[:max_hits]
            for pattern in (xored, added):
                hits = self.search(
                    pattern,
                    session=scan,
                    snapshot=False,
                    max_hits=remain,
                    **kwargs,
                )
                found.extend(hits)
                if max_hits is not None and len(found) >= max_hits:
                    scan.store(found[:max_hits], scan_size=len(raw))
                    return found[:max_hits]
        scan.store(found, scan_size=len(raw))
        return found

    def pointer_scan(
        self,
        target: int,
        *,
        depth: int = 2,
        max_offset: int = 0x200,
        module_roots: bool = True,
        max_nodes: int = 256,
        **kwargs,
    ):
        from phantomlilith.scan import PointerChain, PointerStep

        chains: list[PointerChain] = []
        frontier = [(int(target), [])]
        seen = {int(target)}
        for _level in range(max(int(depth), 1)):
            next_frontier = []
            for current, path in frontier:
                low = max(current - int(max_offset), 0)
                hits = self.search_pointer(
                    low,
                    max_offset=current - low,
                    snapshot=False,
                    max_hits=max_nodes,
                    **kwargs,
                )
                for hit in hits:
                    pointer = int.from_bytes(hit.value, "little")
                    offset = current - pointer
                    if offset < 0 or offset > max_offset:
                        continue
                    step = PointerStep(address=hit.address, offset=offset, module=hit.module, rva=hit.rva)
                    new_path = [step] + path
                    rooted = (not module_roots) or bool(hit.module)
                    if rooted:
                        chains.append(PointerChain(target=int(target), steps=new_path))
                    if hit.address not in seen and len(next_frontier) < max_nodes:
                        seen.add(hit.address)
                        if not rooted or _level + 1 < depth:
                            next_frontier.append((hit.address, new_path))
                if len(chains) >= max_nodes:
                    return chains[:max_nodes]
            frontier = next_frontier
            if not frontier:
                break
        return chains

    def find_xrefs(self, target: int, *, max_hits: int | None = 64, **kwargs):
        from phantomlilith.cpu import decode_x64
        from phantomlilith.scan import SearchHit

        kwargs.setdefault("executable", True)
        regions, range_start, range_end = self._select_regions(
            start=kwargs.get("start"),
            size=kwargs.get("size"),
            refresh=kwargs.get("refresh", True),
            committed_only=kwargs.get("committed_only", True),
            readable_only=True,
            writable=kwargs.get("writable", False),
            executable=True,
            mem_type=kwargs.get("mem_type"),
            module=kwargs.get("module"),
            section=kwargs.get("section"),
            stack=False,
            heap=False,
        )
        hits: list[SearchHit] = []
        for region in regions:
            cursor = max(region.base, range_start)
            end = min(region.base + region.size, range_end)
            blob = self._read_for_scan(cursor, end - cursor)
            if not blob:
                continue
            offset = 0
            while offset < len(blob):
                try:
                    decoded = decode_x64(blob[offset : offset + 16])
                except ValueError:
                    offset += 1
                    continue
                length = max(decoded.length, 1)
                dest = getattr(decoded, "relative_target", None)
                if dest is not None:
                    absolute = cursor + offset + length + int(dest)
                    if absolute == int(target):
                        hits.append(self.make_hit(cursor + offset, blob[offset : offset + length], region))
                        if max_hits is not None and len(hits) >= max_hits:
                            return hits
                offset += length
        return hits

    def rescan(
        self,
        hits=None,
        *,
        value=None,
        bound=None,
        size: int | None = None,
        compare: str = "eq",
        snapshot: bool = True,
        session=None,
        type: str | None = None,
        endian: str | None = None,
        epsilon: float | None = None,
    ):
        from phantomlilith.scan import SearchHit, compare_values, pack_value

        scan = session or self._scan
        source = scan.last_hits if hits is None else list(hits)
        value_type = type or scan.value_type
        endian = endian or scan.endian
        epsilon = scan.epsilon if epsilon is None else epsilon
        width = size or scan.last_scan_size or 1
        expect = value
        if isinstance(value, str) and value_type is None:
            expect, _mask = parse_aob(value) if any(ch in value for ch in "? ") else (value.encode("latin1"), None)
            width = size or len(expect)
        elif value_type and value is not None and not isinstance(value, bytes):
            expect = pack_value(value, value_type, endian=endian)
            width = size or len(expect)
        elif isinstance(value, bytes):
            width = size or len(value)
        kept = []
        for item in source:
            address = item.address if isinstance(item, SearchHit) else int(item)
            previous = scan.last_values.get(address)
            if previous is None and isinstance(item, SearchHit):
                previous = item.value
            try:
                current = self.read(address, width, lift_guards=False)
            except Win32Error:
                continue
            if not compare_values(
                current,
                previous,
                expect,
                compare,
                value_type=value_type,
                endian=endian,
                epsilon=epsilon,
                bound=bound,
            ):
                continue
            kept.append(self.make_hit(address, current))
        scan.last_compare = compare
        if snapshot:
            scan.store(kept, value_type=value_type, scan_size=width)
        else:
            scan.last_hits = kept
        return kept

    @staticmethod
    def _compare_value(current, previous, expect, compare) -> bool:
        from phantomlilith.scan import compare_values

        return compare_values(current, previous, expect, compare)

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
            hits = []
            for index in range(limit):
                window = blob[index : index + plen]
                if all((window[i] & mask[i]) == (pattern[i] & mask[i]) for i in range(plen)):
                    hits.append(base + index)
            return hits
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


from phantomlilith.scan import PointerChain, PointerStep, ScanSession, SearchHit  # noqa: E402
