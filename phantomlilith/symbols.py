from __future__ import annotations

import ctypes
from dataclasses import dataclass

from phantomlilith.api import dbghelp
from phantomlilith.errors import Win32Error
from phantomlilith.log import logger
from phantomlilith.structs.context import CONTEXT, AlignedContext
from phantomlilith.structs.dbghelp import (
    IMAGEHLP_LINE64,
    MAX_SYM_NAME,
    STACKFRAME64,
    SYMBOL_INFO,
    SYMOPT_DEFERRED_LOADS,
    SYMOPT_LOAD_LINES,
    SYMOPT_UNDNAME,
    AddrModeFlat,
)


@dataclass
class SymbolInfo:
    address: int
    module: str | None = None
    symbol: str | None = None
    displacement: int = 0
    file: str | None = None
    line: int | None = None

    @property
    def label(self) -> str:
        if self.module and self.symbol:
            extra = f"+0x{self.displacement:X}" if self.displacement else ""
            return f"{self.module}!{self.symbol}{extra}"
        if self.module:
            return f"{self.module}+0x{self.displacement:X}"
        return f"0x{self.address:X}"


@dataclass
class StackFrame:
    address: int
    module: str | None = None
    symbol: str | None = None
    displacement: int = 0
    file: str | None = None
    line: int | None = None
    stack_pointer: int = 0
    frame_pointer: int = 0

    def __repr__(self) -> str:
        name = self.symbol or f"0x{self.address:X}"
        module = self.module or "?"
        return f"StackFrame({module}!{name} @ 0x{self.address:X})"


class SymbolSession:
    def __init__(self, process) -> None:
        self.process = process
        self._ready = False
        self._loaded: set[int] = set()

    def ensure(self) -> bool:
        if self._ready:
            return True
        handle = self.process.handle
        dbghelp.dbghelp.SymSetOptions(SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS | SYMOPT_LOAD_LINES)
        if not dbghelp.dbghelp.SymInitialize(handle, None, True):
            logger.debug("SymInitialize failed: %s", ctypes.get_last_error())
            return False
        self._ready = True
        try:
            for module in self.process.modules.values():
                self.load_module(module.path or module.name, module.base, module.size)
        except Exception as exc:
            logger.debug("module symbol load failed: %s", exc)
        return True

    def load_module(self, path: str | None, base: int, size: int) -> None:
        if not self._ready or not base or base in self._loaded:
            return
        image = (path or "").encode("utf-8", errors="replace") or None
        dbghelp.dbghelp.SymLoadModuleEx(
            self.process.handle,
            None,
            image,
            None,
            int(base),
            int(size or 0),
            None,
            0,
        )
        self._loaded.add(int(base))

    def close(self) -> None:
        if self._ready:
            dbghelp.dbghelp.SymCleanup(self.process.handle)
        self._ready = False
        self._loaded.clear()

    def lookup(self, address: int) -> SymbolInfo:
        address = int(address)
        module_name = None
        displacement = 0
        try:
            for module in self.process.modules.values():
                if module.base <= address < module.base + module.size:
                    module_name = module.name
                    displacement = address - module.base
                    break
        except Exception:
            pass
        info = SymbolInfo(address=address, module=module_name, displacement=displacement)
        if not self.ensure():
            return info
        symbol = SYMBOL_INFO()
        symbol.SizeOfStruct = 88
        symbol.MaxNameLen = MAX_SYM_NAME
        disp = ctypes.c_ulonglong(0)
        if dbghelp.dbghelp.SymFromAddr(
            self.process.handle,
            address,
            ctypes.byref(disp),
            ctypes.byref(symbol),
        ):
            raw_name = bytes(symbol.Name).split(b"\x00", 1)[0]
            info.symbol = raw_name.decode("utf-8", errors="replace") or None
            info.displacement = int(disp.value)
        line = IMAGEHLP_LINE64()
        line.SizeOfStruct = ctypes.sizeof(IMAGEHLP_LINE64)
        line_disp = ctypes.wintypes.DWORD()
        if dbghelp.dbghelp.SymGetLineFromAddr64(
            self.process.handle,
            address,
            ctypes.byref(line_disp),
            ctypes.byref(line),
        ):
            if line.FileName:
                info.file = line.FileName.decode("utf-8", errors="replace")
            info.line = int(line.LineNumber)
        return info

    def stack(self, thread, *, max_frames: int = 64) -> list[StackFrame]:
        if getattr(self.process, "wow64", False):
            return self._stack_wow64(thread, max_frames=max_frames)
        context = thread.get_context()
        aligned = AlignedContext()
        ctypes.memmove(ctypes.byref(aligned.context), ctypes.byref(context.raw), ctypes.sizeof(CONTEXT))
        frame = STACKFRAME64()
        frame.AddrPC.Offset = int(context.rip)
        frame.AddrPC.Mode = AddrModeFlat
        frame.AddrFrame.Offset = int(context.rbp)
        frame.AddrFrame.Mode = AddrModeFlat
        frame.AddrStack.Offset = int(context.rsp)
        frame.AddrStack.Mode = AddrModeFlat
        frames: list[StackFrame] = []
        machine = 0x8664
        self.ensure()
        for _ in range(max_frames):
            ok = dbghelp.dbghelp.StackWalk64(
                machine,
                self.process.handle,
                thread.handle,
                ctypes.byref(frame),
                ctypes.byref(aligned.context),
                None,
                dbghelp.dbghelp.SymFunctionTableAccess64,
                dbghelp.dbghelp.SymGetModuleBase64,
                None,
            )
            if not ok:
                break
            address = int(frame.AddrPC.Offset)
            if not address:
                break
            symbol = self.lookup(address)
            frames.append(
                StackFrame(
                    address=address,
                    module=symbol.module,
                    symbol=symbol.symbol,
                    displacement=symbol.displacement,
                    file=symbol.file,
                    line=symbol.line,
                    stack_pointer=int(frame.AddrStack.Offset),
                    frame_pointer=int(frame.AddrFrame.Offset),
                )
            )
        if not frames:
            symbol = self.lookup(int(context.rip))
            frames.append(
                StackFrame(
                    address=int(context.rip),
                    module=symbol.module,
                    symbol=symbol.symbol,
                    displacement=symbol.displacement,
                    file=symbol.file,
                    line=symbol.line,
                    stack_pointer=int(context.rsp),
                    frame_pointer=int(context.rbp),
                )
            )
        return frames

    def _stack_wow64(self, thread, *, max_frames: int = 64) -> list[StackFrame]:
        context = thread.get_context()
        frames: list[StackFrame] = []
        eip = int(getattr(context, "eip", context.rip) or 0)
        ebp = int(getattr(context, "ebp", context.rbp) or 0)
        esp = int(getattr(context, "esp", context.rsp) or 0)
        symbol = self.lookup(eip)
        frames.append(
            StackFrame(
                address=eip,
                module=symbol.module,
                symbol=symbol.symbol,
                displacement=symbol.displacement,
                file=symbol.file,
                line=symbol.line,
                stack_pointer=esp,
                frame_pointer=ebp,
            )
        )
        seen = {eip}
        for _ in range(max_frames - 1):
            if not ebp:
                break
            try:
                raw = self.process.memory.read(ebp, 8)
            except Exception:
                break
            next_ebp = int.from_bytes(raw[:4], "little")
            ret = int.from_bytes(raw[4:8], "little")
            if not ret or ret in seen:
                break
            seen.add(ret)
            symbol = self.lookup(ret)
            frames.append(
                StackFrame(
                    address=ret,
                    module=symbol.module,
                    symbol=symbol.symbol,
                    displacement=symbol.displacement,
                    file=symbol.file,
                    line=symbol.line,
                    stack_pointer=ebp,
                    frame_pointer=next_ebp,
                )
            )
            if next_ebp <= ebp:
                break
            ebp = next_ebp
        return frames
