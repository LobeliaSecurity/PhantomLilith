from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from phantomlilith.defines import MemoryProtection, PAGE_SIZE
from phantomlilith.errors import DebuggerError

BreakpointCallback = Callable[["object"], object]


@dataclass
class Breakpoint:
    address: int
    kind: str
    callback: BreakpointCallback | None = None
    condition: Callable[["object"], bool] | None = None
    enabled: bool = True
    hit_count: int = 0
    ignore_count: int = 0
    one_shot: bool = False
    original: bytes = b""
    size: int = 1
    access: str = "execute"
    slot: int | None = None
    page_protect: int | None = None
    name: str = ""

    def should_fire(self, event) -> bool:
        if not self.enabled:
            return False
        self.hit_count += 1
        if self.hit_count <= self.ignore_count:
            return False
        if self.condition and not self.condition(event):
            return False
        return True


class BreakpointTable:
    def __init__(self, session) -> None:
        self.session = session
        self.software_breakpoints: dict[int, Breakpoint] = {}
        self.hardware_breakpoints: dict[int, Breakpoint] = {}
        self.memory_breakpoints: dict[int, Breakpoint] = {}
        self._hw_slots: list[Breakpoint | None] = [None, None, None, None]
        self.pending_reenable: dict[int, int] = {}
        self.temp_software: dict[int, Breakpoint] = {}

    def add_software(
        self,
        address: int,
        callback: BreakpointCallback | None = None,
        *,
        condition=None,
        ignore_count: int = 0,
        one_shot: bool = False,
        name: str = "",
    ) -> Breakpoint:
        address = int(address)
        bp = Breakpoint(
            address=address,
            kind="software",
            callback=callback,
            condition=condition,
            ignore_count=ignore_count,
            one_shot=one_shot,
            name=name,
        )
        self.software_breakpoints[address] = bp
        if self.session.attached:
            self._install_software(bp)
        return bp

    def software(self, address: int, callback: BreakpointCallback | None = None, **kwargs) -> Breakpoint:
        return self.add_software(address, callback, **kwargs)

    def add_hardware(
        self,
        address: int,
        callback: BreakpointCallback | None = None,
        *,
        access: str = "execute",
        size: int = 1,
        condition=None,
        name: str = "",
    ) -> Breakpoint:
        if access not in {"execute", "write", "readwrite"}:
            raise DebuggerError(f"unsupported hardware access: {access}")
        if size not in {1, 2, 4, 8}:
            raise DebuggerError("hardware breakpoint size must be 1, 2, 4, or 8")
        if access == "execute" and size != 1:
            raise DebuggerError("execute hardware breakpoints must use size 1")
        slot = self._alloc_slot()
        bp = Breakpoint(
            address=int(address),
            kind="hardware",
            callback=callback,
            condition=condition,
            size=size,
            access=access,
            slot=slot,
            name=name,
        )
        self._hw_slots[slot] = bp
        self.hardware_breakpoints[bp.address] = bp
        if self.session.attached:
            self.session.apply_hardware_breakpoints()
        return bp

    def hardware(self, address: int, callback: BreakpointCallback | None = None, **kwargs) -> Breakpoint:
        return self.add_hardware(address, callback, **kwargs)

    def add_memory(
        self,
        address: int,
        callback: BreakpointCallback | None = None,
        *,
        size: int = 1,
        access: str = "write",
        condition=None,
        name: str = "",
    ) -> Breakpoint:
        bp = Breakpoint(
            address=int(address),
            kind="memory",
            callback=callback,
            condition=condition,
            size=max(int(size), 1),
            access=access,
            name=name,
        )
        self.memory_breakpoints[bp.address] = bp
        if self.session.attached:
            self._install_memory(bp)
        return bp

    def memory(self, address: int, callback: BreakpointCallback | None = None, **kwargs) -> Breakpoint:
        return self.add_memory(address, callback, **kwargs)

    def software_at(self, address: int) -> Breakpoint | None:
        return self.software_breakpoints.get(int(address)) or self.temp_software.get(int(address))

    def install_all(self) -> None:
        for bp in list(self.software_breakpoints.values()):
            self._install_software(bp)
        for bp in list(self.memory_breakpoints.values()):
            self._install_memory(bp)
        self.session.apply_hardware_breakpoints()

    def remove_all(self) -> None:
        for address, bp in list(self.software_breakpoints.items()):
            self._restore_software(bp)
            self.software_breakpoints.pop(address, None)
        for address, bp in list(self.temp_software.items()):
            self._restore_software(bp)
            self.temp_software.pop(address, None)
        for bp in list(self.memory_breakpoints.values()):
            self._restore_memory(bp)
        self.memory_breakpoints.clear()
        self._hw_slots = [None, None, None, None]
        self.hardware_breakpoints.clear()
        if self.session.attached:
            self.session.apply_hardware_breakpoints()
        self.pending_reenable.clear()

    def remove(self, bp: Breakpoint) -> None:
        if bp.kind == "software":
            self._restore_software(bp)
            self.software_breakpoints.pop(bp.address, None)
            self.temp_software.pop(bp.address, None)
        elif bp.kind == "hardware":
            if bp.slot is not None:
                self._hw_slots[bp.slot] = None
            self.hardware_breakpoints.pop(bp.address, None)
            self.session.apply_hardware_breakpoints()
        elif bp.kind == "memory":
            self._restore_memory(bp)
            self.memory_breakpoints.pop(bp.address, None)

    def _install_software(self, bp: Breakpoint) -> None:
        memory = self.session.process.memory
        current = memory.read(bp.address, 1)
        if current == b"\xCC" and bp.original:
            return
        bp.original = current
        memory.write(bp.address, b"\xCC", record=False)
        memory.flush(bp.address, 1)

    def _restore_software(self, bp: Breakpoint) -> None:
        if not bp.original:
            return
        memory = self.session.process.memory
        try:
            memory.write(bp.address, bp.original, record=False)
            memory.flush(bp.address, 1)
        except Exception:
            pass

    def reenable_software(self, address: int) -> None:
        bp = self.software_at(address)
        if bp and bp.enabled and not bp.one_shot:
            self._install_software(bp)

    def _install_memory(self, bp: Breakpoint) -> None:
        memory = self.session.process.memory
        page = bp.address & ~(PAGE_SIZE - 1)
        region = memory.query(page)
        protect = region.protect & ~MemoryProtection.PAGE_GUARD
        bp.page_protect = protect
        memory.protect(page, PAGE_SIZE, protect | MemoryProtection.PAGE_GUARD)

    def _restore_memory(self, bp: Breakpoint) -> None:
        if bp.page_protect is None:
            return
        page = bp.address & ~(PAGE_SIZE - 1)
        try:
            self.session.process.memory.protect(page, PAGE_SIZE, bp.page_protect)
        except Exception:
            pass

    def rearm_memory(self, bp: Breakpoint) -> None:
        if bp.enabled:
            self._install_memory(bp)

    def memory_hit(self, address: int) -> Breakpoint | None:
        for bp in self.memory_breakpoints.values():
            if bp.address <= address < bp.address + bp.size:
                return bp
        return None

    def memory_on_page(self, address: int) -> list[Breakpoint]:
        page = address & ~(PAGE_SIZE - 1)
        return [
            bp
            for bp in self.memory_breakpoints.values()
            if (bp.address & ~(PAGE_SIZE - 1)) == page
            or ((bp.address + bp.size - 1) & ~(PAGE_SIZE - 1)) == page
        ]

    def hardware_from_dr6(self, dr6: int) -> Breakpoint | None:
        for slot, bp in enumerate(self._hw_slots):
            if bp and (dr6 & (1 << slot)):
                return bp
        return None

    def encode_dr7(self) -> int:
        dr7 = 0
        rw_map = {"execute": 0b00, "write": 0b01, "readwrite": 0b11}
        len_map = {1: 0b00, 2: 0b01, 8: 0b10, 4: 0b11}
        for slot, bp in enumerate(self._hw_slots):
            if not bp or not bp.enabled:
                continue
            dr7 |= 1 << (slot * 2)
            dr7 |= rw_map[bp.access] << (16 + slot * 4)
            dr7 |= len_map[bp.size] << (18 + slot * 4)
        return dr7

    def hardware_addresses(self) -> list[int]:
        return [bp.address if bp else 0 for bp in self._hw_slots]

    def _alloc_slot(self) -> int:
        for index, current in enumerate(self._hw_slots):
            if current is None:
                return index
        raise DebuggerError("no free hardware breakpoint slots")
