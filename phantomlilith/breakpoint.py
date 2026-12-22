from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Iterable

from phantomlilith.defines import MemoryProtection, PAGE_SIZE
from phantomlilith.errors import DebuggerError

BreakpointCallback = Callable[["object"], object]
ConditionCallback = Callable[["object"], bool]


def when_reg(name: str, *, eq=None, ne=None, min=None, max=None) -> ConditionCallback:
    register = name.lower()

    def _check(event) -> bool:
        cpu = event.context
        if cpu is None:
            return False
        value = getattr(cpu, register)
        if eq is not None and value != eq:
            return False
        if ne is not None and value == ne:
            return False
        if min is not None and value < min:
            return False
        if max is not None and value > max:
            return False
        return True

    return _check


def when_thread(tid: int) -> ConditionCallback:
    wanted = int(tid)

    def _check(event) -> bool:
        return bool(event.thread and event.thread.tid == wanted)

    return _check


@dataclass
class Breakpoint:
    address: int
    kind: str
    callback: BreakpointCallback | None = None
    condition: ConditionCallback | None = None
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
    action: str = "continue"
    spec: str | None = None
    group: str = ""
    thread_id: int | None = None
    sample_every: int = 1
    deferred: bool = False
    break_on_return: bool = False
    last_value: bytes = b""
    table: object | None = field(default=None, repr=False, compare=False)

    def should_fire(self, event) -> bool:
        if not self.enabled or self.deferred:
            return False
        if self.thread_id is not None:
            thread = getattr(event, "thread", None)
            if thread is None or thread.tid != self.thread_id:
                return False
        self.hit_count += 1
        if self.hit_count <= self.ignore_count:
            return False
        if self.action == "sample":
            every = max(int(self.sample_every), 1)
            if ((self.hit_count - self.ignore_count) % every) != 0:
                return False
        if self.condition and not self.condition(event):
            return False
        return True

    def enable(self) -> "Breakpoint":
        if self.table is not None:
            self.table.enable(self)
        else:
            self.enabled = True
        return self

    def disable(self) -> "Breakpoint":
        if self.table is not None:
            self.table.disable(self)
        else:
            self.enabled = False
        return self

    def remove(self) -> None:
        if self.table is not None:
            self.table.remove(self)


class BreakpointTable:
    def __init__(self, session) -> None:
        self.session = session
        self.software_breakpoints: dict[int, Breakpoint] = {}
        self.hardware_breakpoints: dict[int, Breakpoint] = {}
        self.memory_breakpoints: dict[int, Breakpoint] = {}
        self._hw_slots: list[Breakpoint | None] = [None, None, None, None]
        self.pending_reenable: dict[int, int] = {}
        self.temp_software: dict[int, Breakpoint] = {}
        self.deferred_breakpoints: list[Breakpoint] = []

    def _common_kwargs(self, kwargs: dict) -> dict:
        action = kwargs.pop("action", "continue")
        if action not in {"continue", "log", "stop", "sample"}:
            raise DebuggerError(f"unsupported breakpoint action: {action}")
        return {
            "condition": kwargs.pop("condition", None),
            "ignore_count": int(kwargs.pop("ignore_count", 0) or 0),
            "one_shot": bool(kwargs.pop("one_shot", False)),
            "name": kwargs.pop("name", "") or "",
            "action": action,
            "group": kwargs.pop("group", "") or "",
            "thread_id": kwargs.pop("thread_id", None),
            "sample_every": int(kwargs.pop("sample_every", 1) or 1),
            "break_on_return": bool(kwargs.pop("break_on_return", False)),
        }

    def resolve_address(self, address: int | str) -> tuple[int | None, str | None]:
        if isinstance(address, str):
            spec = address.strip()
            try:
                return int(self.session.process.resolve(spec)), spec
            except Exception:
                return None, spec
        return int(address), None

    def _make_breakpoint(self, kind: str, address: int, callback, spec: str | None, extra: dict) -> Breakpoint:
        bp = Breakpoint(
            address=int(address or 0),
            kind=kind,
            callback=callback,
            spec=spec,
            deferred=address is None or address == 0 and spec is not None,
            table=self,
            **extra,
        )
        if spec and (address is None):
            bp.deferred = True
            bp.address = 0
        return bp

    def add_software(
        self,
        address: int | str,
        callback: BreakpointCallback | None = None,
        **kwargs,
    ) -> Breakpoint:
        extra = self._common_kwargs(kwargs)
        resolved, spec = self.resolve_address(address)
        if resolved is None:
            bp = self._make_breakpoint("software", 0, callback, spec, extra)
            bp.deferred = True
            self.deferred_breakpoints.append(bp)
            return bp
        if resolved in self.software_breakpoints:
            raise DebuggerError(f"software breakpoint already set at 0x{resolved:X}")
        bp = self._make_breakpoint("software", resolved, callback, spec, extra)
        bp.deferred = False
        self.software_breakpoints[resolved] = bp
        if self.session.attached and bp.enabled:
            self._install_software(bp)
        return bp

    def software(self, address: int | str, callback: BreakpointCallback | None = None, **kwargs) -> Breakpoint:
        return self.add_software(address, callback, **kwargs)

    def add_hardware(
        self,
        address: int | str,
        callback: BreakpointCallback | None = None,
        **kwargs,
    ) -> Breakpoint:
        access = kwargs.pop("access", "execute")
        size = int(kwargs.pop("size", 1))
        extra = self._common_kwargs(kwargs)
        if access not in {"execute", "write", "readwrite"}:
            raise DebuggerError(f"unsupported hardware access: {access}")
        if size not in {1, 2, 4, 8}:
            raise DebuggerError("hardware breakpoint size must be 1, 2, 4, or 8")
        if access == "execute" and size != 1:
            raise DebuggerError("execute hardware breakpoints must use size 1")
        resolved, spec = self.resolve_address(address)
        if resolved is None:
            bp = self._make_breakpoint("hardware", 0, callback, spec, extra)
            bp.deferred = True
            bp.access = access
            bp.size = size
            self.deferred_breakpoints.append(bp)
            return bp
        if size > 1 and (resolved % size) != 0:
            raise DebuggerError("hardware breakpoint address is not aligned to size")
        slot = self._alloc_slot()
        bp = self._make_breakpoint("hardware", resolved, callback, spec, extra)
        bp.deferred = False
        bp.size = size
        bp.access = access
        bp.slot = slot
        self._hw_slots[slot] = bp
        self.hardware_breakpoints[slot] = bp
        self._snapshot_watch(bp)
        if self.session.attached:
            self.session.apply_hardware_breakpoints()
        return bp

    def hardware(self, address: int | str, callback: BreakpointCallback | None = None, **kwargs) -> Breakpoint:
        return self.add_hardware(address, callback, **kwargs)

    def add_memory(
        self,
        address: int | str,
        callback: BreakpointCallback | None = None,
        **kwargs,
    ) -> Breakpoint:
        size = max(int(kwargs.pop("size", 1)), 1)
        access = kwargs.pop("access", "write")
        extra = self._common_kwargs(kwargs)
        resolved, spec = self.resolve_address(address)
        if resolved is None:
            bp = self._make_breakpoint("memory", 0, callback, spec, extra)
            bp.deferred = True
            bp.size = size
            bp.access = access
            self.deferred_breakpoints.append(bp)
            return bp
        bp = self._make_breakpoint("memory", resolved, callback, spec, extra)
        bp.deferred = False
        bp.size = size
        bp.access = access
        self.memory_breakpoints[bp.address] = bp
        self._snapshot_watch(bp)
        if self.session.attached and bp.enabled:
            self._install_memory(bp)
        return bp

    def memory(self, address: int | str, callback: BreakpointCallback | None = None, **kwargs) -> Breakpoint:
        return self.add_memory(address, callback, **kwargs)

    def defer(self, spec: str, callback: BreakpointCallback | None = None, *, kind: str = "software", **kwargs) -> Breakpoint:
        if kind == "hardware":
            return self.add_hardware(spec, callback, **kwargs)
        if kind == "memory":
            return self.add_memory(spec, callback, **kwargs)
        return self.add_software(spec, callback, **kwargs)

    def software_many(self, hits: Iterable, callback: BreakpointCallback | None = None, **kwargs) -> list[Breakpoint]:
        created = []
        for item in hits:
            address = item.address if hasattr(item, "address") else int(item)
            created.append(self.add_software(address, callback, **kwargs))
        return created

    def watch_hits(self, hits: Iterable, callback: BreakpointCallback | None = None, **kwargs) -> list[Breakpoint]:
        items = list(hits)
        created = []
        access = kwargs.pop("access", "write")
        for item in items:
            address = item.address if hasattr(item, "address") else int(item)
            size = item.size if hasattr(item, "size") else int(kwargs.get("size", 1) or 1)
            if len(created) < 4 and size in {1, 2, 4, 8} and (size == 1 or address % size == 0):
                hw_kwargs = dict(kwargs)
                created.append(self.add_hardware(address, callback, access=access if access != "execute" else "write", size=size, **hw_kwargs))
            else:
                mem_kwargs = dict(kwargs)
                created.append(self.add_memory(address, callback, access=access, size=size, **mem_kwargs))
        return created

    def software_at(self, address: int) -> Breakpoint | None:
        return self.software_breakpoints.get(int(address)) or self.temp_software.get(int(address))

    def list(self, *, kind: str | None = None, group: str | None = None) -> list[Breakpoint]:
        items = (
            list(self.software_breakpoints.values())
            + list(self.hardware_breakpoints.values())
            + list(self.memory_breakpoints.values())
            + list(self.deferred_breakpoints)
            + list(self.temp_software.values())
        )
        if kind:
            items = [bp for bp in items if bp.kind == kind]
        if group is not None:
            items = [bp for bp in items if bp.group == group]
        return items

    def find(self, *, name: str | None = None, address: int | None = None, spec: str | None = None) -> Breakpoint | None:
        for bp in self.list():
            if name is not None and bp.name != name:
                continue
            if address is not None and bp.address != int(address):
                continue
            if spec is not None and bp.spec != spec:
                continue
            if name is None and address is None and spec is None:
                continue
            return bp
        return None

    def enable(self, bp: Breakpoint) -> None:
        bp.enabled = True
        if bp.deferred or not self.session.attached:
            return
        if bp.kind == "software":
            self._install_software(bp)
        elif bp.kind == "memory":
            self._install_memory(bp)
        elif bp.kind == "hardware":
            self.session.apply_hardware_breakpoints()

    def disable(self, bp: Breakpoint) -> None:
        bp.enabled = False
        if bp.deferred or not self.session.attached:
            return
        if bp.kind == "software":
            self._restore_software(bp)
        elif bp.kind == "memory":
            self._restore_memory(bp)
        elif bp.kind == "hardware":
            self.session.apply_hardware_breakpoints()

    def enable_group(self, group: str) -> None:
        for bp in self.list(group=group):
            self.enable(bp)

    def disable_group(self, group: str) -> None:
        for bp in self.list(group=group):
            self.disable(bp)

    def clear(self, *, kind: str | None = None, group: str | None = None) -> None:
        for bp in list(self.list(kind=kind, group=group)):
            if bp.address in self.temp_software and self.temp_software.get(bp.address) is bp:
                continue
            self.remove(bp)

    def install_all(self) -> None:
        self.resolve_deferred()
        for bp in list(self.software_breakpoints.values()):
            if bp.enabled:
                self._install_software(bp)
        for bp in list(self.memory_breakpoints.values()):
            if bp.enabled:
                self._install_memory(bp)
        self.session.apply_hardware_breakpoints()

    def resolve_deferred(self, module_name: str | None = None) -> list[Breakpoint]:
        resolved: list[Breakpoint] = []
        remain: list[Breakpoint] = []
        for bp in self.deferred_breakpoints:
            spec = bp.spec or ""
            if module_name and "!" in spec:
                owner = spec.split("!", 1)[0].lower()
                if owner != module_name.lower() and not owner.endswith(module_name.lower()):
                    remain.append(bp)
                    continue
            if module_name and "+" in spec:
                owner = spec.split("+", 1)[0].lower()
                if owner != module_name.lower() and not owner.endswith(module_name.lower()):
                    remain.append(bp)
                    continue
            address, _spec = self.resolve_address(spec) if spec else (None, None)
            if address is None:
                remain.append(bp)
                continue
            bp.address = address
            bp.deferred = False
            self._activate_resolved(bp)
            resolved.append(bp)
        self.deferred_breakpoints = remain
        return resolved

    def _activate_resolved(self, bp: Breakpoint) -> None:
        if bp.kind == "software":
            if bp.address in self.software_breakpoints:
                raise DebuggerError(f"software breakpoint already set at 0x{bp.address:X}")
            self.software_breakpoints[bp.address] = bp
            if self.session.attached and bp.enabled:
                self._install_software(bp)
        elif bp.kind == "hardware":
            if bp.size > 1 and (bp.address % bp.size) != 0:
                raise DebuggerError("hardware breakpoint address is not aligned to size")
            slot = self._alloc_slot()
            bp.slot = slot
            self._hw_slots[slot] = bp
            self.hardware_breakpoints[slot] = bp
            self._snapshot_watch(bp)
            if self.session.attached:
                self.session.apply_hardware_breakpoints()
        elif bp.kind == "memory":
            self.memory_breakpoints[bp.address] = bp
            self._snapshot_watch(bp)
            if self.session.attached and bp.enabled:
                self._install_memory(bp)

    def park_module(self, base: int, size: int) -> None:
        end = int(base) + max(int(size), 1)
        for bp in list(self.list()):
            if bp.deferred or not (base <= bp.address < end):
                continue
            self._uninstall(bp)
            if bp.kind == "software":
                self.software_breakpoints.pop(bp.address, None)
            elif bp.kind == "hardware" and bp.slot is not None:
                self._hw_slots[bp.slot] = None
                self.hardware_breakpoints.pop(bp.slot, None)
                bp.slot = None
            elif bp.kind == "memory":
                self.memory_breakpoints.pop(bp.address, None)
            if bp.spec:
                bp.deferred = True
                bp.address = 0
                if bp not in self.deferred_breakpoints:
                    self.deferred_breakpoints.append(bp)
            else:
                bp.enabled = False

    def _uninstall(self, bp: Breakpoint) -> None:
        if bp.kind == "software":
            self._restore_software(bp)
        elif bp.kind == "memory":
            self._restore_memory(bp)
        elif bp.kind == "hardware" and self.session.attached:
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
        self.deferred_breakpoints.clear()
        if self.session.attached:
            self.session.apply_hardware_breakpoints()
        self.pending_reenable.clear()

    def remove(self, bp: Breakpoint) -> None:
        if bp in self.deferred_breakpoints:
            self.deferred_breakpoints.remove(bp)
            return
        if bp.kind == "software":
            self._restore_software(bp)
            self.software_breakpoints.pop(bp.address, None)
            self.temp_software.pop(bp.address, None)
        elif bp.kind == "hardware":
            if bp.slot is not None:
                self._hw_slots[bp.slot] = None
                self.hardware_breakpoints.pop(bp.slot, None)
            if self.session.attached:
                self.session.apply_hardware_breakpoints()
        elif bp.kind == "memory":
            self._restore_memory(bp)
            self.memory_breakpoints.pop(bp.address, None)

    def _snapshot_watch(self, bp: Breakpoint) -> None:
        if bp.kind == "software" or bp.deferred or not bp.address:
            return
        try:
            bp.last_value = self.session.process.memory.read(bp.address, bp.size, lift_guards=False)
        except Exception:
            bp.last_value = b""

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
        start_page = bp.address & ~(PAGE_SIZE - 1)
        end_page = (bp.address + bp.size - 1) & ~(PAGE_SIZE - 1)
        page = start_page
        protect = None
        while page <= end_page:
            region = memory.query(page)
            current = region.protect & ~MemoryProtection.PAGE_GUARD
            if protect is None:
                protect = current
            memory.protect(page, PAGE_SIZE, current | MemoryProtection.PAGE_GUARD)
            page += PAGE_SIZE
        bp.page_protect = protect

    def _restore_memory(self, bp: Breakpoint) -> None:
        if bp.page_protect is None:
            return
        start_page = bp.address & ~(PAGE_SIZE - 1)
        end_page = (bp.address + bp.size - 1) & ~(PAGE_SIZE - 1)
        page = start_page
        while page <= end_page:
            try:
                self.session.process.memory.protect(page, PAGE_SIZE, bp.page_protect)
            except Exception:
                pass
            page += PAGE_SIZE

    def rearm_memory(self, bp: Breakpoint) -> None:
        if bp.enabled and not bp.deferred:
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

    def encode_dr7(self, thread_id: int | None = None) -> int:
        dr7 = 0
        rw_map = {"execute": 0b00, "write": 0b01, "readwrite": 0b11}
        len_map = {1: 0b00, 2: 0b01, 8: 0b10, 4: 0b11}
        for slot, bp in enumerate(self._hw_slots):
            if not bp or not bp.enabled or bp.deferred:
                continue
            if bp.thread_id is not None and thread_id is not None and bp.thread_id != thread_id:
                continue
            dr7 |= 1 << (slot * 2)
            dr7 |= rw_map[bp.access] << (16 + slot * 4)
            dr7 |= len_map[bp.size] << (18 + slot * 4)
        return dr7

    def hardware_addresses(self, thread_id: int | None = None) -> list[int]:
        addresses = []
        for bp in self._hw_slots:
            if not bp or not bp.enabled or bp.deferred:
                addresses.append(0)
                continue
            if bp.thread_id is not None and thread_id is not None and bp.thread_id != thread_id:
                addresses.append(0)
                continue
            addresses.append(bp.address)
        return addresses

    def _alloc_slot(self) -> int:
        for index, current in enumerate(self._hw_slots):
            if current is None:
                return index
        raise DebuggerError("no free hardware breakpoint slots")
