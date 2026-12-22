from __future__ import annotations

import ctypes
import ctypes.wintypes
from dataclasses import dataclass
from pathlib import Path

from phantomlilith.api import advapi32, kernel32, ntdll, psapi
from phantomlilith.cpu import CpuContext
from phantomlilith.defines import (
    ContextFlags,
    DesiredAccess,
    EnumProcessModulesFilterFlag,
    PrivilegeAttributes,
    SE_DEBUG_NAME,
    TokenAccess,
)
from phantomlilith.errors import DebuggerError, Win32Error, check_bool
from phantomlilith.handle import Handle
from phantomlilith.log import logger
from phantomlilith.memory import MemoryMap
from phantomlilith.pe import PeImage
from phantomlilith.structs.context import AlignedContext
from phantomlilith.structs.memory import MODULEINFO
from phantomlilith.structs.peb import (
    LDR_DATA_TABLE_ENTRY,
    PEB,
    PEB_LDR_DATA,
    RTL_USER_PROCESS_PARAMETERS,
    TEB,
)
from phantomlilith.structs.process import UNICODE_STRING
from phantomlilith.structs.token import LUID, TOKEN_PRIVILEGES

PROCESS_READ_ACCESS = (
    DesiredAccess.PROCESS_QUERY_INFORMATION
    | DesiredAccess.PROCESS_VM_READ
    | DesiredAccess.PROCESS_QUERY_LIMITED_INFORMATION
)
PROCESS_RW_ACCESS = (
    PROCESS_READ_ACCESS
    | DesiredAccess.PROCESS_VM_WRITE
    | DesiredAccess.PROCESS_VM_OPERATION
    | DesiredAccess.PROCESS_SUSPEND_RESUME
    | DesiredAccess.PROCESS_TERMINATE
)
THREAD_ACCESS = (
    DesiredAccess.THREAD_GET_CONTEXT
    | DesiredAccess.THREAD_SET_CONTEXT
    | DesiredAccess.THREAD_SUSPEND_RESUME
    | DesiredAccess.THREAD_QUERY_INFORMATION
    | DesiredAccess.THREAD_QUERY_LIMITED_INFORMATION
)


@dataclass(frozen=True)
class ProcessSnapshot:
    pid: int
    name: str
    path: str | None = None

    def __repr__(self) -> str:
        return f"ProcessSnapshot(pid={self.pid}, name={self.name!r})"


def enable_debug_privilege() -> None:
    process = kernel32.kernel32.GetCurrentProcess()
    token = Handle(
        advapi32.open_process_token(
            process, TokenAccess.TOKEN_ADJUST_PRIVILEGES | TokenAccess.TOKEN_QUERY
        )
    )
    try:
        luid = LUID()
        check_bool(
            advapi32.advapi32.LookupPrivilegeValueW(None, SE_DEBUG_NAME, ctypes.byref(luid)),
            "LookupPrivilegeValueW",
        )
        privileges = TOKEN_PRIVILEGES()
        privileges.PrivilegeCount = 1
        privileges.Privileges[0].Luid = luid
        privileges.Privileges[0].Attributes = PrivilegeAttributes.SE_PRIVILEGE_ENABLED
        check_bool(
            advapi32.advapi32.AdjustTokenPrivileges(
                int(token), False, ctypes.byref(privileges), 0, None, None
            ),
            "AdjustTokenPrivileges",
        )
        last = ctypes.get_last_error()
        if last:
            logger.debug("AdjustTokenPrivileges status %s", last)
    finally:
        token.close()


def _image_path(handle: int) -> str | None:
    size = ctypes.wintypes.DWORD(32768)
    buf = ctypes.create_unicode_buffer(size.value)
    if kernel32.kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
        return buf.value
    return None


def list_processes() -> list[ProcessSnapshot]:
    snapshots: list[ProcessSnapshot] = []
    for pid in psapi.enum_processes():
        if pid == 0:
            continue
        handle_value = kernel32.kernel32.OpenProcess(
            DesiredAccess.PROCESS_QUERY_LIMITED_INFORMATION, False, pid
        )
        path = None
        name = ""
        if handle_value:
            handle = Handle(handle_value)
            try:
                path = _image_path(int(handle))
                if path:
                    name = Path(path).name
            finally:
                handle.close()
        snapshots.append(ProcessSnapshot(pid=pid, name=name, path=path))
    snapshots.sort(key=lambda item: (item.name.lower(), item.pid))
    return snapshots


def find_process(name: str) -> ProcessSnapshot:
    target = name.lower()
    matches = [
        item
        for item in list_processes()
        if item.name.lower() == target or (item.path and Path(item.path).name.lower() == target)
    ]
    if not matches:
        raise DebuggerError(f"process not found: {name}")
    return matches[0]


def read_remote_unicode(memory: MemoryMap, unicode: UNICODE_STRING) -> str:
    length = int(unicode.Length)
    buffer = int(unicode.Buffer or 0)
    if not length or not buffer:
        return ""
    raw = memory.read(buffer, length)
    return raw.decode("utf-16le", errors="replace")


class PebView:
    def __init__(self, process: Process) -> None:
        self.process = process
        self._peb: PEB | None = None
        self._parameters: RTL_USER_PROCESS_PARAMETERS | None = None
        self._modules: list[Module] | None = None

    def invalidate(self) -> None:
        self._peb = None
        self._parameters = None
        self._modules = None

    @property
    def address(self) -> int:
        return int(self.process.peb_address or 0)

    def read(self, *, refresh: bool = False) -> PEB:
        if not self.address:
            raise DebuggerError("PEB address is not available")
        if self._peb is None or refresh:
            self._peb = PEB.from_bytes(self.process.memory.read(self.address, PEB.sizeof()))
            self._parameters = None
        return self._peb

    @property
    def image_base(self) -> int:
        return int(self.read().ImageBaseAddress or 0)

    @property
    def ldr_address(self) -> int:
        return int(self.read().Ldr or 0)

    @property
    def parameters(self) -> RTL_USER_PROCESS_PARAMETERS:
        if self._parameters is not None:
            return self._parameters
        peb = self.read()
        address = int(peb.ProcessParameters or 0)
        if not address:
            raise DebuggerError("ProcessParameters is not available")
        self._parameters = RTL_USER_PROCESS_PARAMETERS.from_bytes(
            self.process.memory.read(address, RTL_USER_PROCESS_PARAMETERS.sizeof())
        )
        return self._parameters

    @property
    def command_line(self) -> str:
        return read_remote_unicode(self.process.memory, self.parameters.CommandLine)

    @property
    def image_path(self) -> str:
        return read_remote_unicode(self.process.memory, self.parameters.ImagePathName)

    @property
    def current_directory(self) -> str:
        return read_remote_unicode(self.process.memory, self.parameters.CurrentDirectoryPath)

    def modules(self) -> list[Module]:
        if self._modules is not None:
            return list(self._modules)
        ldr_address = self.ldr_address
        if not ldr_address:
            return []
        ldr = PEB_LDR_DATA.from_bytes(
            self.process.memory.read(ldr_address, PEB_LDR_DATA.sizeof())
        )
        head = ldr_address + PEB_LDR_DATA.InLoadOrderModuleList.offset
        flink = int(ldr.InLoadOrderModuleList.Flink or 0)
        modules: list[Module] = []
        seen = set()
        while flink and flink != head and flink not in seen:
            seen.add(flink)
            entry = LDR_DATA_TABLE_ENTRY.from_bytes(
                self.process.memory.read(flink, LDR_DATA_TABLE_ENTRY.sizeof())
            )
            base = int(entry.DllBase or 0)
            name = read_remote_unicode(self.process.memory, entry.BaseDllName)
            path = read_remote_unicode(self.process.memory, entry.FullDllName)
            if base:
                modules.append(
                    Module(
                        process=self.process,
                        name=name or f"mod_{base:X}",
                        path=path,
                        base=base,
                        size=int(entry.SizeOfImage),
                        entry=int(entry.EntryPoint or 0),
                    )
                )
            flink = int(entry.InLoadOrderLinks.Flink or 0)
        self._modules = modules
        return list(modules)


class TebView:
    def __init__(self, thread: Thread) -> None:
        self.thread = thread

    def read(self) -> TEB:
        address = int(self.thread.teb_base or 0)
        if not address:
            raise DebuggerError("TEB address is not available")
        return TEB.from_bytes(self.thread.process.memory.read(address, TEB.sizeof()))

    @property
    def process_id(self) -> int:
        return int(self.read().ClientIdProcess or 0)

    @property
    def thread_id(self) -> int:
        return int(self.read().ClientIdThread or 0)

    @property
    def peb_address(self) -> int:
        return int(self.read().ProcessEnvironmentBlock or 0)

    @property
    def stack_base(self) -> int:
        return int(self.read().NtTib.StackBase or 0)

    @property
    def stack_limit(self) -> int:
        return int(self.read().NtTib.StackLimit or 0)


class Module:
    def __init__(
        self,
        process: Process,
        name: str,
        path: str,
        base: int,
        size: int,
        entry: int,
    ) -> None:
        self.process = process
        self.name = name
        self.path = path
        self.base = int(base)
        self.size = int(size)
        self.entry = int(entry)
        self._pe: PeImage | None = None

    @property
    def key(self) -> str:
        return self.name.lower()

    def offset(self, rva: int) -> int:
        return self.base + int(rva)

    def pe(self) -> PeImage:
        if self._pe is None:
            self._pe = PeImage(self.process.memory, self.base)
        return self._pe

    def export(self, name: str) -> int:
        return self.pe().export(name)

    def __repr__(self) -> str:
        return f"Module(name={self.name!r}, base=0x{self.base:X}, size=0x{self.size:X})"


class Thread:
    def __init__(
        self,
        process: Process,
        tid: int,
        handle: int | None = None,
        *,
        owns_handle: bool = False,
        start_address: int | None = None,
        teb_base: int | None = None,
    ) -> None:
        self.process = process
        self.tid = int(tid)
        self._handle = Handle(handle, owns=owns_handle) if handle else None
        self.start_address = start_address
        self.teb_base = teb_base
        self.teb = TebView(self)

    @property
    def handle(self) -> int:
        if self._handle and self._handle.value:
            return int(self._handle)
        opened = kernel32.open_thread(THREAD_ACCESS, False, self.tid)
        self._handle = Handle(opened, owns=True)
        return opened

    def refresh_teb(self) -> int | None:
        try:
            info = ntdll.query_thread_basic_information(self.handle)
            self.teb_base = int(info.TebBaseAddress or 0) or None
        except Exception as exc:
            logger.debug("TEB query failed for tid %s: %s", self.tid, exc)
        return self.teb_base

    def get_context(self, flags: int | None = None) -> CpuContext:
        if self.process.wow64:
            from phantomlilith.structs.context import AlignedWow64Context, WOW64_CONTEXT

            aligned = AlignedWow64Context()
            aligned.context.ContextFlags = flags if flags and flags < 0x00100000 else 0x0001003F
            check_bool(
                kernel32.kernel32.Wow64GetThreadContext(self.handle, ctypes.byref(aligned.context)),
                "Wow64GetThreadContext",
            )
            cpu = CpuContext.from_wow64(aligned.context)
            cpu._aligned = aligned
            return cpu
        aligned = AlignedContext()
        aligned.context.ContextFlags = flags or ContextFlags.CONTEXT_ALL
        check_bool(
            kernel32.kernel32.GetThreadContext(self.handle, ctypes.byref(aligned.context)),
            "GetThreadContext",
        )
        cpu = CpuContext(aligned.context)
        cpu._aligned = aligned
        return cpu

    def set_context(self, context: CpuContext | AlignedContext) -> None:
        if self.process.wow64:
            raw = context.to_wow64() if isinstance(context, CpuContext) else context.context
            check_bool(
                kernel32.kernel32.Wow64SetThreadContext(self.handle, ctypes.byref(raw)),
                "Wow64SetThreadContext",
            )
            return
        raw = context.raw if isinstance(context, CpuContext) else context.context
        check_bool(
            kernel32.kernel32.SetThreadContext(self.handle, ctypes.byref(raw)),
            "SetThreadContext",
        )

    def stack(self, max_frames: int = 64):
        return self.process.symbols().stack(self, max_frames=max_frames)

    @property
    def context(self) -> CpuContext:
        return self.get_context()

    @context.setter
    def context(self, value: CpuContext) -> None:
        self.set_context(value)

    def suspend(self) -> int:
        result = kernel32.kernel32.SuspendThread(self.handle)
        if result == 0xFFFFFFFF:
            raise Win32Error.from_last_error("SuspendThread")
        return int(result)

    def resume(self) -> int:
        result = kernel32.kernel32.ResumeThread(self.handle)
        if result == 0xFFFFFFFF:
            raise Win32Error.from_last_error("ResumeThread")
        return int(result)

    def close(self) -> None:
        if self._handle and self._handle.owns:
            self._handle.close()

    def __repr__(self) -> str:
        return f"Thread(tid={self.tid}, start=0x{(self.start_address or 0):X})"


class Process:
    def __init__(self, pid: int) -> None:
        self.pid = int(pid)
        self.name = ""
        self.path = ""
        self._handle: Handle | None = None
        self.image_base: int | None = None
        self.entry_point: int | None = None
        self.peb_address: int | None = None
        self.threads: dict[int, Thread] = {}
        self._modules: dict[str, Module] = {}
        self.memory = MemoryMap(self._require_handle)
        self.memory.bind_process(self)
        self.peb = PebView(self)
        self._owns_handle = True
        self.wow64 = False
        self._symbols = None

    @property
    def handle(self) -> int:
        return self._require_handle()

    @property
    def modules(self) -> dict[str, Module]:
        if not self._modules:
            self.refresh_modules()
        return self._modules

    def _require_handle(self) -> int:
        if not self._handle or not self._handle.value:
            raise DebuggerError("process handle is not open")
        return int(self._handle)

    def open(self, write: bool = True) -> Process:
        enable_debug_privilege()
        access = PROCESS_RW_ACCESS if write else PROCESS_READ_ACCESS
        try:
            handle = kernel32.open_process(access, False, self.pid)
        except Win32Error:
            handle = kernel32.open_process(PROCESS_READ_ACCESS, False, self.pid)
        self.attach_handle(handle, owns=True)
        self.refresh_identity()
        self.detect_wow64()
        self.refresh_peb()
        self.refresh_modules()
        self.memory.refresh()
        return self

    def attach_handle(self, handle: int, *, owns: bool) -> None:
        if self._handle and self._owns_handle:
            self._handle.close()
        self._handle = Handle(handle, owns=owns)
        self._owns_handle = owns

    def refresh_identity(self) -> None:
        path = _image_path(self.handle)
        if path:
            self.path = path
            self.name = Path(path).name
        elif not self.name:
            self.name = f"pid_{self.pid}"

    def detect_wow64(self) -> bool:
        wow64 = ctypes.wintypes.BOOL()
        check_bool(
            kernel32.kernel32.IsWow64Process(self.handle, ctypes.byref(wow64)),
            "IsWow64Process",
        )
        self.wow64 = bool(wow64.value)
        return self.wow64

    def ensure_native_64bit(self) -> None:
        self.detect_wow64()

    def symbols(self):
        from phantomlilith.symbols import SymbolSession

        if self._symbols is None:
            self._symbols = SymbolSession(self)
        return self._symbols

    def lookup(self, address: int):
        return self.symbols().lookup(int(address))

    def dump(self, path, *, full: bool = False):
        from phantomlilith.dump import write_minidump

        return write_minidump(self, path, full=full)

    def disassemble(self, address: int, count: int = 8):
        from phantomlilith.cpu import disassemble

        items = []
        cursor = int(address)
        for _ in range(max(int(count), 1)):
            data = self.memory.read(cursor, 16)
            decoded = disassemble(data, address=cursor)
            items.append(decoded)
            cursor += max(decoded.length, 1)
        return items

    def refresh_peb(self) -> None:
        if self.wow64:
            try:
                self.peb_address = ntdll.query_wow64_peb(self.handle)
            except Exception as exc:
                logger.debug("WoW64 PEB query failed: %s", exc)
                self.peb_address = None
            self.peb.invalidate()
            return
        info = ntdll.query_process_basic_information(self.handle)
        self.peb_address = int(info.PebBaseAddress or 0) or None
        self.peb.invalidate()
        if self.peb_address:
            try:
                self.image_base = self.peb.image_base
            except Exception as exc:
                logger.debug("PEB image base read failed: %s", exc)

    def refresh_modules(self) -> dict[str, Module]:
        modules: dict[str, Module] = {}
        try:
            flag = (
                EnumProcessModulesFilterFlag.LIST_MODULES_ALL
                if self.wow64
                else EnumProcessModulesFilterFlag.LIST_MODULES_64BIT
            )
            handles = psapi.enum_process_modules(self.handle, flag)
        except Win32Error as exc:
            logger.debug("EnumProcessModulesEx failed: %s", exc)
            handles = []
        for module_handle in handles:
            info = MODULEINFO()
            if not psapi.psapi.GetModuleInformation(
                self.handle, module_handle, ctypes.byref(info), ctypes.sizeof(info)
            ):
                continue
            buf = ctypes.create_unicode_buffer(32768)
            psapi.psapi.GetModuleFileNameExW(
                self.handle, module_handle, buf, len(buf)
            )
            path = buf.value
            name = Path(path).name if path else f"mod_{int(info.lpBaseOfDll or 0):X}"
            module = Module(
                process=self,
                name=name,
                path=path,
                base=int(info.lpBaseOfDll or 0),
                size=int(info.SizeOfImage or 0),
                entry=int(info.EntryPoint or 0),
            )
            modules[module.key] = module
        if not modules:
            try:
                for module in self.peb.modules():
                    modules[module.key] = module
            except Exception as exc:
                logger.debug("PEB module walk failed: %s", exc)
        self._modules = modules
        self.peb.invalidate()
        self.memory.invalidate()
        if self.image_base and not self.entry_point:
            main = next(
                (item for item in modules.values() if item.base == self.image_base),
                None,
            )
            if main:
                self.entry_point = main.entry or None
                if not self.entry_point:
                    try:
                        self.entry_point = main.pe().entry_point
                    except Exception:
                        pass
        return modules

    def add_module(self, module: Module) -> None:
        self._modules[module.key] = module

    def remove_module(self, base: int) -> None:
        drop = [key for key, module in self._modules.items() if module.base == base]
        for key in drop:
            del self._modules[key]

    def refresh_threads(self) -> dict[int, Thread]:
        try:
            tids = kernel32.enum_process_threads(self.pid)
        except Exception as exc:
            logger.debug("thread enumeration failed: %s", exc)
            tids = list(self.threads)
        for tid in tids:
            if tid not in self.threads:
                thread = Thread(self, tid)
                self.add_thread(thread)
                thread.refresh_teb()
        return self.threads

    def add_thread(self, thread: Thread) -> None:
        self.threads[thread.tid] = thread

    def remove_thread(self, tid: int) -> None:
        thread = self.threads.pop(tid, None)
        if thread:
            thread.close()

    def windows(self, **kwargs):
        from phantomlilith.window import list_windows

        return list_windows(pid=self.pid, **kwargs)

    def monitors(self):
        from phantomlilith.window import list_monitors, monitor_from_window

        related = []
        seen = set()
        for window in self.windows(visible_only=False):
            try:
                monitor = monitor_from_window(window.hwnd)
            except Exception:
                continue
            if monitor.handle in seen:
                continue
            seen.add(monitor.handle)
            related.append(monitor)
        return related or list_monitors()

    def screenshot(self, **kwargs):
        from phantomlilith.capture import screenshot

        kwargs.setdefault("pid", self.pid)
        return screenshot(**kwargs)

    def resolve(self, spec: str) -> int:
        text = spec.strip()
        if "!" in text:
            module_name, export_name = text.split("!", 1)
            try:
                return self.modules[module_name.lower()].export(export_name)
            except Exception:
                resolved = self._resolve_symbol(text)
                if resolved is not None:
                    return resolved
                resolved = self._resolve_symbol(export_name)
                if resolved is not None:
                    return resolved
                raise
        if "+" in text:
            module_name, offset = text.split("+", 1)
            return self.modules[module_name.lower()].offset(int(offset, 0))
        if text.lower().startswith("0x") or text.isdigit():
            return int(text, 0)
        if "!" in text:
            raise DebuggerError(f"cannot resolve address: {spec}")
        resolved = self._resolve_symbol(text)
        if resolved is not None:
            return resolved
        raise DebuggerError(f"cannot resolve address: {spec}")

    def _resolve_symbol(self, name: str) -> int | None:
        try:
            session = self.symbols()
            if not session.ensure():
                return None
            from phantomlilith.api import dbghelp
            from phantomlilith.structs.dbghelp import MAX_SYM_NAME, SYMBOL_INFO

            symbol = SYMBOL_INFO()
            symbol.SizeOfStruct = 88
            symbol.MaxNameLen = MAX_SYM_NAME
            encoded = name.encode("utf-8")
            if dbghelp.dbghelp.SymFromName(self.handle, encoded, ctypes.byref(symbol)):
                return int(symbol.Address)
        except Exception as exc:
            logger.debug("symbol resolve failed for %s: %s", name, exc)
        return None

    def close(self) -> None:
        for thread in list(self.threads.values()):
            thread.close()
        self.threads.clear()
        if self._symbols is not None:
            try:
                self._symbols.close()
            except Exception:
                pass
            self._symbols = None
        if self._handle and self._owns_handle:
            self._handle.close()
        self._handle = None

    def __repr__(self) -> str:
        base = f"0x{self.image_base:X}" if self.image_base else "None"
        return f"Process(pid={self.pid}, name={self.name!r}, image_base={base})"

    def __enter__(self) -> Process:
        if not self._handle:
            self.open()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        try:
            self.memory.undo_all()
        finally:
            self.close()


def open_process(pid: int, write: bool = True) -> Process:
    return Process(pid).open(write=write)
