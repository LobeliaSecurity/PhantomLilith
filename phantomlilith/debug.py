from __future__ import annotations

import asyncio
import ctypes
import ctypes.wintypes
import queue
import threading
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Callable

from phantomlilith.api import kernel32
from phantomlilith.breakpoint import Breakpoint, BreakpointTable
from phantomlilith.cpu import CpuContext, decode_x64
from phantomlilith.defines import (
    ContextFlags,
    ContinueStatus,
    CreateProcessFlags,
    DebugEventCodes,
    PAGE_SIZE,
    StatusCodes,
    TimeoutInterval,
)
from phantomlilith.errors import DebuggerError, Win32Error, check_bool
from phantomlilith.handle import Handle
from phantomlilith.log import logger
from phantomlilith.process import THREAD_ACCESS, Process, Thread, enable_debug_privilege
from phantomlilith.structs.debug import DEBUG_EVENT
from phantomlilith.structs.process import PROCESS_INFORMATION, STARTUPINFOW

Handler = Callable[["DebugEvent"], Any]


@dataclass
class DebugEvent:
    session: "DebugSession"
    raw: DEBUG_EVENT
    kind: str
    process: Process
    thread: Thread | None = None
    address: int | None = None
    exception_code: int | None = None
    first_chance: bool | None = None
    message: str | None = None
    continue_status: int | None = None
    breakpoint: Breakpoint | None = None
    extra: dict = field(default_factory=dict)
    cpu: CpuContext | None = None

    @property
    def context(self) -> CpuContext | None:
        if self.cpu is not None:
            return self.cpu
        if not self.thread:
            return None
        self.cpu = self.thread.get_context()
        return self.cpu

    def flush_context(self) -> None:
        if self.thread and self.cpu is not None:
            self.thread.set_context(self.cpu)

    @property
    def stack(self):
        cached = self.extra.get("stack")
        if cached is not None:
            return cached
        if self.thread:
            return self.thread.stack()
        return []

    @property
    def disassembly(self):
        cached = self.extra.get("disassembly")
        if cached is not None:
            return cached
        if self.cpu is not None:
            return self.process.disassemble(self.cpu.rip, 8)
        return []


class DebugSession:
    def __init__(
        self,
        process: Process,
        *,
        kill_on_exit: bool = False,
        follow_children: bool = False,
        dump_on_exception: str | None = None,
    ) -> None:
        self.process = process
        self.kill_on_exit = kill_on_exit
        self.follow_children = follow_children
        self.dump_on_exception = dump_on_exception
        self.children: dict[int, Process] = {}
        self.attached = False
        self.running = False
        self.exit_code: int | None = None
        self.breakpoints = BreakpointTable(self)
        self._handlers: dict[str, list[Handler]] = defaultdict(list)
        self._created_by_launch = False
        self._launch_info: PROCESS_INFORMATION | None = None
        self._initial_break_seen = False
        self._pending_step: dict[int, dict] = {}
        self._continue_status = ContinueStatus.DBG_CONTINUE
        self._stop_flag = False
        self.last_event: DebugEvent | None = None
        self._pending_raw: DEBUG_EVENT | None = None
        self._pending_event: DebugEvent | None = None
        self._debug_thread: threading.Thread | None = None
        self._commands: queue.Queue[str] = queue.Queue()
        self._ready = threading.Event()
        self._run_finished = threading.Event()
        self._boot_error: BaseException | None = None
        self._closing = False
        self._launch_command = None
        self._launch_directory: str | None = None

    @property
    def _stop_requested(self) -> bool:
        return self._stop_flag

    @_stop_requested.setter
    def _stop_requested(self, value: bool) -> None:
        if value:
            self.request_stop()
        else:
            self._stop_flag = False

    def _on_debug_thread(self) -> bool:
        return self._debug_thread is not None and threading.current_thread() is self._debug_thread

    def request_stop(self) -> None:
        self._stop_flag = True
        if self.running and self.process._handle:
            try:
                kernel32.kernel32.DebugBreakProcess(self.process.handle)
            except Exception as exc:
                logger.debug("DebugBreakProcess during stop failed: %s", exc)

    def _start_debug_thread(self, bootstrap) -> None:
        self._ready.clear()
        self._boot_error = None
        self._closing = False
        self._debug_thread = threading.Thread(
            target=self._debug_main,
            args=(bootstrap,),
            name=f"phantomlilith-debug-{self.process.pid or 'launch'}",
            daemon=True,
        )
        self._debug_thread.start()
        if not self._ready.wait(15):
            raise DebuggerError("timed out starting debugger thread")
        if self._boot_error is not None:
            raise self._boot_error

    def _debug_main(self, bootstrap) -> None:
        try:
            bootstrap()
            self.attached = True
        except BaseException as exc:
            self._boot_error = exc
            self.attached = False
            self._ready.set()
            return
        self._ready.set()
        self._command_loop()

    def _command_loop(self) -> None:
        while not self._closing:
            try:
                command = self._commands.get(timeout=0.1)
            except queue.Empty:
                continue
            if command == "run":
                try:
                    self._run_loop()
                finally:
                    self.running = False
                    self._run_finished.set()
            elif command == "detach":
                try:
                    self._detach_on_thread()
                finally:
                    self._closing = True
                    self._run_finished.set()
                break

    def on(self, event_name: str, handler: Handler) -> Handler:
        self._handlers[event_name].append(handler)
        return handler

    def _emit(self, event: DebugEvent) -> Any:
        result = None
        for handler in self._handlers.get(event.kind, []):
            current = handler(event)
            if current is not None:
                result = current
        if event.continue_status is None and isinstance(result, int):
            event.continue_status = result
        return result

    def attach(self) -> "DebugSession":
        self._start_debug_thread(self._attach_on_thread)
        return self

    def _attach_on_thread(self) -> None:
        enable_debug_privilege()
        check_bool(
            kernel32.kernel32.DebugActiveProcess(self.process.pid),
            "DebugActiveProcess",
        )
        check_bool(
            kernel32.kernel32.DebugSetProcessKillOnExit(self.kill_on_exit),
            "DebugSetProcessKillOnExit",
        )
        self.attached = True
        self._pump_until_ready()

    def _launch_on_thread(self) -> None:
        enable_debug_privilege()
        command = self._launch_command
        if isinstance(command, (list, tuple)):
            command_line = " ".join(
                f'"{part}"' if (" " in str(part) or not str(part)) else str(part)
                for part in command
            )
            application = str(command[0])
        else:
            command_line = str(command)
            application = None
        startup = STARTUPINFOW()
        startup.cb = ctypes.sizeof(STARTUPINFOW)
        info = PROCESS_INFORMATION()
        cmdline = ctypes.create_unicode_buffer(command_line)
        debug_flag = (
            CreateProcessFlags.DEBUG_PROCESS
            if self.follow_children
            else CreateProcessFlags.DEBUG_ONLY_THIS_PROCESS
        )
        flags = debug_flag | CreateProcessFlags.CREATE_UNICODE_ENVIRONMENT
        check_bool(
            kernel32.kernel32.CreateProcessW(
                application,
                cmdline,
                None,
                None,
                False,
                flags,
                None,
                self._launch_directory,
                ctypes.byref(startup),
                ctypes.byref(info),
            ),
            "CreateProcessW",
        )
        check_bool(
            kernel32.kernel32.DebugSetProcessKillOnExit(self.kill_on_exit),
            "DebugSetProcessKillOnExit",
        )
        self.process.pid = int(info.dwProcessId)
        self._launch_info = info
        self.attached = True
        self._pump_until_ready()

    def _pump_until_ready(self) -> None:
        # Consume the attach/launch burst until the initial system breakpoint.
        while True:
            raw = self._wait_event(timeout_ms=5000)
            if raw is None:
                raise DebuggerError("timed out waiting for initial debug events")
            event = self._dispatch(raw, initial=True)
            if event.kind == "breakpoint" and event.extra.get("system"):
                self._initial_break_seen = True
                self.breakpoints.install_all()
                self._pending_raw = raw
                self._pending_event = event
                break
            self._continue_event(raw, event)

    def _continue_pending(self) -> None:
        if self._pending_raw is None or self._pending_event is None:
            return
        raw = self._pending_raw
        event = self._pending_event
        self._pending_raw = None
        self._pending_event = None
        self._continue_event(raw, event)

    def run(self) -> int | None:
        if not self.attached:
            raise DebuggerError("session is not attached")
        if self._on_debug_thread():
            return self._run_loop()
        self._stop_flag = False
        self._run_finished.clear()
        self._commands.put("run")
        try:
            while not self._run_finished.wait(0.1):
                pass
        except KeyboardInterrupt:
            logger.debug("keyboard interrupt, stopping debug loop")
            self.request_stop()
            self._run_finished.wait(5)
        return self.exit_code

    async def run_async(self) -> int | None:
        return await asyncio.to_thread(self.run)

    def _run_loop(self) -> int | None:
        self.running = True
        try:
            self._continue_pending()
            while self.running and not self._stop_flag:
                raw = self._wait_event(timeout_ms=50)
                if raw is None:
                    continue
                event = self._dispatch(raw, initial=False)
                if self._stop_flag and event.extra.get("stop"):
                    self._pending_raw = raw
                    self._pending_event = event
                    self.running = False
                    break
                self._continue_event(raw, event)
        except KeyboardInterrupt:
            logger.debug("keyboard interrupt, stopping debug loop")
            self._stop_flag = True
        finally:
            self.running = False
        return self.exit_code

    def pause(self) -> None:
        if not self.attached:
            raise DebuggerError("session is not attached")
        check_bool(
            kernel32.kernel32.DebugBreakProcess(self.process.handle),
            "DebugBreakProcess",
        )

    def continue_(self) -> None:
        self._continue_status = ContinueStatus.DBG_CONTINUE

    def step_into(self, thread: Thread | None = None) -> None:
        thread = thread or self._current_thread()
        context = thread.get_context()
        context.enable_trap_flag()
        thread.set_context(context)
        self._pending_step[thread.tid] = {"reason": "step_into"}

    def run_to(self, address: int | str, thread: Thread | None = None) -> None:
        resolved, _spec = self.breakpoints.resolve_address(address)
        if resolved is None:
            raise DebuggerError(f"cannot resolve address: {address}")
        bp = Breakpoint(
            address=resolved,
            kind="software",
            one_shot=True,
            action="stop",
            name="run_to",
            table=self.breakpoints,
        )
        self.breakpoints.temp_software[resolved] = bp
        if self.attached:
            self.breakpoints._install_software(bp)

    def step_out(self, thread: Thread | None = None) -> None:
        thread = thread or self._current_thread()
        context = thread.get_context()
        try:
            raw = self.process.memory.read(context.rsp, 8)
        except Exception as exc:
            raise DebuggerError(f"cannot read return address: {exc}") from exc
        target = int.from_bytes(raw, "little")
        if not target:
            raise DebuggerError("return address is null")
        self.run_to(target, thread)

    def step_over(self, thread: Thread | None = None) -> None:
        thread = thread or self._current_thread()
        context = thread.get_context()
        data = self.process.memory.read(context.rip, 16)
        decoded = decode_x64(data)
        if decoded.is_call:
            next_address = context.rip + decoded.length
            bp = Breakpoint(
                address=next_address,
                kind="software",
                one_shot=True,
                name="step_over",
            )
            self.breakpoints.temp_software[next_address] = bp
            self.breakpoints._install_software(bp)
            self._pending_step[thread.tid] = {
                "reason": "step_over",
                "address": next_address,
            }
        else:
            self.step_into(thread)

    def detach(self) -> None:
        if self._debug_thread is None:
            if self.attached:
                self._detach_on_thread()
            return
        if not self.attached and not self._debug_thread.is_alive():
            return
        self.request_stop()
        if self._on_debug_thread():
            self._detach_on_thread()
            self._closing = True
            return
        if self._debug_thread.is_alive():
            self._commands.put("detach")
            self._debug_thread.join(timeout=10)
        self.attached = False
        self.running = False

    def _detach_on_thread(self) -> None:
        if not self.attached:
            return
        try:
            self.breakpoints.remove_all()
            self.process.memory.undo_all()
        except Exception as exc:
            logger.debug("cleanup before detach failed: %s", exc)
        self._continue_pending()
        kernel32.kernel32.DebugActiveProcessStop(self.process.pid)
        self.attached = False
        self.running = False

    def kill(self, exit_code: int = 1) -> None:
        check_bool(
            kernel32.kernel32.TerminateProcess(self.process.handle, exit_code),
            "TerminateProcess",
        )

    def apply_hardware_breakpoints(self, threads: list[Thread] | None = None) -> None:
        flags = (
            ContextFlags.CONTEXT_DEBUG_REGISTERS
            | ContextFlags.CONTEXT_CONTROL
            | ContextFlags.CONTEXT_INTEGER
        )
        targets = list(self.process.threads.values()) if threads is None else threads
        for thread in targets:
            try:
                addresses = self.breakpoints.hardware_addresses(thread.tid)
                dr7 = self.breakpoints.encode_dr7(thread.tid)
                context = thread.get_context(flags)
                context.raw.Dr0 = addresses[0]
                context.raw.Dr1 = addresses[1]
                context.raw.Dr2 = addresses[2]
                context.raw.Dr3 = addresses[3]
                context.raw.Dr6 = 0
                context.raw.Dr7 = dr7
                thread.set_context(context)
            except Exception as exc:
                logger.debug("failed to apply hardware breakpoints to %s: %s", thread.tid, exc)

    def _current_thread(self) -> Thread:
        if self.last_event and self.last_event.thread:
            return self.last_event.thread
        if self.process.threads:
            return next(iter(self.process.threads.values()))
        raise DebuggerError("no current thread")

    def _wait_event(self, timeout_ms: int) -> DEBUG_EVENT | None:
        raw = DEBUG_EVENT()
        if kernel32.wait_for_debug_event(raw, timeout_ms):
            return raw
        if self.process._handle and self.process.handle:
            wait = kernel32.kernel32.WaitForSingleObject(self.process.handle, 0)
            if wait == TimeoutInterval.WAIT_OBJECT_0 and self.exit_code is None:
                code = ctypes.wintypes.DWORD()
                kernel32.kernel32.GetExitCodeProcess(self.process.handle, ctypes.byref(code))
                self.exit_code = int(code.value)
                self.running = False
        return None

    def _continue_event(self, raw: DEBUG_EVENT, event: DebugEvent) -> None:
        status = event.continue_status
        if status is None:
            status = self._continue_status
        if raw.dwDebugEventCode:
            try:
                kernel32.continue_debug_event(raw.dwProcessId, raw.dwThreadId, status)
            except Win32Error as exc:
                logger.debug("ContinueDebugEvent failed: %s", exc)
        self._continue_status = ContinueStatus.DBG_CONTINUE

    def _thread_for(self, tid: int) -> Thread:
        thread = self.process.threads.get(tid)
        if thread:
            return thread
        thread = Thread(self.process, tid)
        self.process.add_thread(thread)
        thread.refresh_teb()
        return thread

    def _dispatch(self, raw: DEBUG_EVENT, *, initial: bool) -> DebugEvent:
        code = int(raw.dwDebugEventCode)
        tid = int(raw.dwThreadId)
        thread = self.process.threads.get(tid)
        event = DebugEvent(
            session=self,
            raw=raw,
            kind="unknown",
            process=self.process,
            thread=thread,
        )
        pid = int(raw.dwProcessId)
        if (
            self.follow_children
            and self.process.pid
            and pid != int(self.process.pid)
            and code != DebugEventCodes.CREATE_PROCESS_DEBUG_EVENT
        ):
            event = self._on_child_event(raw)
            self.last_event = event
            self._emit(event)
            return event
        if code == DebugEventCodes.CREATE_PROCESS_DEBUG_EVENT:
            event = self._on_create_process(raw)
        elif code == DebugEventCodes.CREATE_THREAD_DEBUG_EVENT:
            event = self._on_create_thread(raw)
        elif code == DebugEventCodes.EXIT_THREAD_DEBUG_EVENT:
            event = self._on_exit_thread(raw)
        elif code == DebugEventCodes.EXIT_PROCESS_DEBUG_EVENT:
            event = self._on_exit_process(raw)
        elif code == DebugEventCodes.LOAD_DLL_DEBUG_EVENT:
            event = self._on_load_dll(raw)
        elif code == DebugEventCodes.UNLOAD_DLL_DEBUG_EVENT:
            event = self._on_unload_dll(raw)
        elif code == DebugEventCodes.OUTPUT_DEBUG_STRING_EVENT:
            event = self._on_debug_string(raw)
        elif code == DebugEventCodes.EXCEPTION_DEBUG_EVENT:
            event = self._on_exception(raw, initial=initial)
        elif code == DebugEventCodes.RIP_EVENT:
            event.kind = "rip"
            event.continue_status = ContinueStatus.DBG_CONTINUE
        else:
            event.continue_status = ContinueStatus.DBG_CONTINUE
        self.last_event = event
        if (
            event.cpu is None
            and event.thread
            and event.kind in {"breakpoint", "single_step", "exception"}
        ):
            try:
                event.cpu = event.thread.get_context()
            except Exception as exc:
                logger.debug("context fetch failed: %s", exc)
        if event.kind in {"breakpoint", "single_step", "exception"}:
            try:
                event.extra["stack"] = event.thread.stack() if event.thread else []
                if event.cpu is not None:
                    event.extra["disassembly"] = event.process.disassemble(event.cpu.rip, 1)
            except Exception as exc:
                logger.debug("stack/disassembly fill failed: %s", exc)
            if self.dump_on_exception and event.kind == "exception":
                try:
                    event.process.dump(self.dump_on_exception)
                except Exception as exc:
                    logger.debug("exception dump failed: %s", exc)
        self._emit(event)
        event.flush_context()
        return event

    @property
    def stack(self):
        if self.last_event and self.last_event.thread:
            return self.last_event.thread.stack()
        return []

    @property
    def disassembly(self):
        if self.last_event and self.last_event.cpu:
            return self.process.disassemble(self.last_event.cpu.rip, 8)
        return []

    def dump(self, path, *, full: bool = False):
        return self.process.dump(path, full=full)

    def _on_create_process(self, raw: DEBUG_EVENT) -> DebugEvent:
        info = raw.u.CreateProcessInfo
        if info.hFile:
            Handle(info.hFile, owns=True).close()
        pid = int(raw.dwProcessId)
        if self.process.pid and pid != int(self.process.pid) and self.follow_children:
            return self._on_child_create(raw)
        self.process.pid = pid or self.process.pid
        self.process.attach_handle(int(info.hProcess), owns=False)
        self.process.image_base = int(info.lpBaseOfImage or 0) or None
        self.process.entry_point = int(info.lpStartAddress or 0) or None
        self.process.refresh_identity()
        self.process.ensure_native_64bit()
        self.process.refresh_peb()
        thread = Thread(
            self.process,
            int(raw.dwThreadId),
            handle=int(info.hThread) if info.hThread else None,
            owns_handle=False,
            start_address=int(info.lpStartAddress or 0) or None,
            teb_base=int(info.lpThreadLocalBase or 0) or None,
        )
        self.process.add_thread(thread)
        thread.refresh_teb()
        self.process.refresh_modules()
        self.process.memory.refresh()
        event = DebugEvent(
            session=self,
            raw=raw,
            kind="create_process",
            process=self.process,
            thread=thread,
            address=self.process.entry_point,
            continue_status=ContinueStatus.DBG_CONTINUE,
        )
        return event

    def _on_create_thread(self, raw: DEBUG_EVENT) -> DebugEvent:
        info = raw.u.CreateThread
        thread = Thread(
            self.process,
            int(raw.dwThreadId),
            handle=int(info.hThread) if info.hThread else None,
            owns_handle=False,
            start_address=int(info.lpStartAddress or 0) or None,
            teb_base=int(info.lpThreadLocalBase or 0) or None,
        )
        self.process.add_thread(thread)
        thread.refresh_teb()
        if self.breakpoints.hardware_breakpoints:
            self.apply_hardware_breakpoints(threads=[thread])
        return DebugEvent(
            session=self,
            raw=raw,
            kind="thread_create",
            process=self.process,
            thread=thread,
            address=thread.start_address,
            continue_status=ContinueStatus.DBG_CONTINUE,
        )

    def _on_exit_thread(self, raw: DEBUG_EVENT) -> DebugEvent:
        tid = int(raw.dwThreadId)
        thread = self.process.threads.get(tid)
        event = DebugEvent(
            session=self,
            raw=raw,
            kind="thread_exit",
            process=self.process,
            thread=thread,
            continue_status=ContinueStatus.DBG_CONTINUE,
        )
        self.process.remove_thread(tid)
        return event

    def _on_child_create(self, raw: DEBUG_EVENT) -> DebugEvent:
        info = raw.u.CreateProcessInfo
        pid = int(raw.dwProcessId)
        child = Process(pid)
        child.attach_handle(int(info.hProcess), owns=False)
        child.image_base = int(info.lpBaseOfImage or 0) or None
        child.entry_point = int(info.lpStartAddress or 0) or None
        try:
            child.refresh_identity()
            child.detect_wow64()
            child.refresh_modules()
            child.memory.refresh()
        except Exception as exc:
            logger.debug("child process init failed: %s", exc)
        self.children[pid] = child
        if info.hThread:
            Handle(int(info.hThread), owns=True).close()
        return DebugEvent(
            session=self,
            raw=raw,
            kind="child_create",
            process=child,
            address=child.entry_point,
            extra={"pid": pid},
            continue_status=ContinueStatus.DBG_CONTINUE,
        )

    def _on_child_event(self, raw: DEBUG_EVENT) -> DebugEvent:
        pid = int(raw.dwProcessId)
        child = self.children.get(pid)
        code = int(raw.dwDebugEventCode)
        kind = "child_event"
        if code == DebugEventCodes.EXIT_PROCESS_DEBUG_EVENT:
            kind = "child_exit"
            if child is not None:
                child.close()
                self.children.pop(pid, None)
        elif code == DebugEventCodes.LOAD_DLL_DEBUG_EVENT:
            kind = "child_dll_load"
            if raw.u.LoadDll.hFile:
                Handle(int(raw.u.LoadDll.hFile), owns=True).close()
        return DebugEvent(
            session=self,
            raw=raw,
            kind=kind,
            process=child or self.process,
            continue_status=ContinueStatus.DBG_CONTINUE,
            extra={"pid": pid},
        )

    def _on_exit_process(self, raw: DEBUG_EVENT) -> DebugEvent:
        self.exit_code = int(raw.u.ExitProcess.dwExitCode)
        self.running = False
        return DebugEvent(
            session=self,
            raw=raw,
            kind="exit",
            process=self.process,
            continue_status=ContinueStatus.DBG_CONTINUE,
            extra={"exit_code": self.exit_code},
        )

    def _on_load_dll(self, raw: DEBUG_EVENT) -> DebugEvent:
        info = raw.u.LoadDll
        path = self._debug_image_name(info.lpImageName, bool(info.fUnicode), info.hFile)
        if info.hFile:
            Handle(int(info.hFile), owns=True).close()
        base = int(info.lpBaseOfDll or 0)
        self.process.refresh_modules()
        self.process.memory.invalidate()
        name = path.split("\\")[-1] if path else f"mod_{base:X}"
        try:
            module = self.process.modules.get(name.lower())
            size = int(module.size) if module is not None else 0
            self.process.symbols().load_module(path or name, base, size)
        except Exception as exc:
            logger.debug("SymLoadModuleEx failed: %s", exc)
        try:
            self.breakpoints.resolve_deferred(name)
        except Exception as exc:
            logger.debug("deferred breakpoint resolve failed: %s", exc)
        event = DebugEvent(
            session=self,
            raw=raw,
            kind="dll_load",
            process=self.process,
            thread=self.process.threads.get(int(raw.dwThreadId)),
            address=base,
            extra={"path": path, "name": name},
            continue_status=ContinueStatus.DBG_CONTINUE,
        )
        return event

    def _on_unload_dll(self, raw: DEBUG_EVENT) -> DebugEvent:
        base = int(raw.u.UnloadDll.lpBaseOfDll or 0)
        module = next((item for item in self.process.modules.values() if item.base == base), None)
        size = int(module.size) if module is not None else PAGE_SIZE
        try:
            self.breakpoints.park_module(base, size)
        except Exception as exc:
            logger.debug("breakpoint park failed: %s", exc)
        self.process.remove_module(base)
        self.process.memory.invalidate()
        return DebugEvent(
            session=self,
            raw=raw,
            kind="dll_unload",
            process=self.process,
            address=base,
            continue_status=ContinueStatus.DBG_CONTINUE,
        )

    def _on_debug_string(self, raw: DEBUG_EVENT) -> DebugEvent:
        info = raw.u.DebugString
        address = int(info.lpDebugStringData or 0)
        length = int(info.nDebugStringLength or 0)
        message = ""
        if address and length:
            try:
                raw_bytes = self.process.memory.read(address, length)
                if info.fUnicode:
                    message = raw_bytes.decode("utf-16le", errors="replace").rstrip("\x00")
                else:
                    message = raw_bytes.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            except Exception as exc:
                logger.debug("debug string read failed: %s", exc)
        return DebugEvent(
            session=self,
            raw=raw,
            kind="debug_string",
            process=self.process,
            thread=self.process.threads.get(int(raw.dwThreadId)),
            address=address,
            message=message,
            continue_status=ContinueStatus.DBG_CONTINUE,
        )

    def _on_exception(self, raw: DEBUG_EVENT, *, initial: bool) -> DebugEvent:
        record = raw.u.Exception.ExceptionRecord
        code = int(record.ExceptionCode) & 0xFFFFFFFF
        address = int(record.ExceptionAddress or 0)
        first = bool(raw.u.Exception.dwFirstChance)
        thread = self._thread_for(int(raw.dwThreadId))
        event = DebugEvent(
            session=self,
            raw=raw,
            kind="exception",
            process=self.process,
            thread=thread,
            address=address,
            exception_code=code,
            first_chance=first,
            continue_status=ContinueStatus.DBG_EXCEPTION_NOT_HANDLED,
        )

        if code == StatusCodes.STATUS_BREAKPOINT:
            return self._on_breakpoint(event, initial=initial)
        if code == StatusCodes.STATUS_SINGLE_STEP:
            return self._on_single_step(event)
        if code == StatusCodes.STATUS_GUARD_PAGE_VIOLATION:
            return self._on_guard_page(event)
        return event

    def _on_breakpoint(self, event: DebugEvent, *, initial: bool) -> DebugEvent:
        address = int(event.address or 0)
        bp = self.breakpoints.software_at(address)
        # Some kernels report RIP already advanced? Windows reports ExceptionAddress at INT3.
        if bp is None:
            bp = self.breakpoints.software_at(address - 1)
            if bp:
                address = address - 1
                event.address = address
        if bp:
            thread = event.thread
            context = thread.get_context()
            if context.rip != address:
                context.rip = address
                thread.set_context(context)
            self.breakpoints._restore_software(bp)
            fired = bp.should_fire(event)
            event.kind = "breakpoint"
            event.breakpoint = bp
            event.continue_status = ContinueStatus.DBG_CONTINUE
            event.cpu = thread.get_context()
            event.cpu.rip = address
            self._finish_breakpoint(event, bp, fired)
            event.flush_context()
            if bp.one_shot and fired:
                self.breakpoints.remove(bp)
            else:
                context = thread.get_context()
                context.rip = address
                context.enable_trap_flag()
                thread.set_context(context)
                event.cpu = context
                self._pending_step[thread.tid] = {
                    "reason": "reenable_software",
                    "address": bp.address,
                }
            return event

        event.kind = "breakpoint"
        event.extra["system"] = (not self._initial_break_seen) or initial
        event.continue_status = ContinueStatus.DBG_CONTINUE
        return event

    def _on_single_step(self, event: DebugEvent) -> DebugEvent:
        thread = event.thread
        context = thread.get_context(
            ContextFlags.CONTEXT_ALL | ContextFlags.CONTEXT_DEBUG_REGISTERS
        )
        pending = self._pending_step.pop(thread.tid, None)
        hw = self.breakpoints.hardware_from_dr6(int(context.raw.Dr6))
        if pending and pending.get("reason") == "reenable_software":
            self.breakpoints.reenable_software(int(pending["address"]))
            context.disable_trap_flag()
            context.raw.Dr6 = 0
            thread.set_context(context)
            event.cpu = context
            event.kind = "single_step"
            event.continue_status = ContinueStatus.DBG_CONTINUE
            event.extra["reason"] = "reenable_software"
            return event
        if hw:
            fired = hw.should_fire(event)
            event.kind = "breakpoint"
            event.breakpoint = hw
            event.address = hw.address
            event.continue_status = ContinueStatus.DBG_CONTINUE
            self._fill_watch_extra(event, hw, access=hw.access, fault=hw.address)
            self._finish_breakpoint(event, hw, fired)
            if hw.one_shot and fired:
                self.breakpoints.remove(hw)
            context.raw.Dr6 = 0
            thread.set_context(context)
            event.cpu = context
            return event
        if pending and pending.get("reason") == "rearm_memory":
            watch_event = pending.get("event")
            watch_bp = pending.get("watch")
            fired = bool(pending.get("fired"))
            if watch_bp is not None:
                try:
                    new_value = self.process.memory.read(watch_bp.address, watch_bp.size, lift_guards=False)
                except Exception:
                    new_value = b""
                watch_bp.last_value = new_value
                if watch_event is not None:
                    watch_event.extra["new_value"] = new_value
                    self._finish_breakpoint(watch_event, watch_bp, fired)
                    if watch_bp.one_shot and fired:
                        self.breakpoints.remove(watch_bp)
            for bp in pending.get("breakpoints") or []:
                self.breakpoints.rearm_memory(bp)
            context.disable_trap_flag()
            thread.set_context(context)
            event.cpu = context
            event.kind = "single_step"
            event.continue_status = ContinueStatus.DBG_CONTINUE
            event.extra["reason"] = "rearm_memory"
            if watch_event is not None and watch_event.extra.get("stop"):
                event.extra["stop"] = True
                event.breakpoint = watch_bp
                event.extra["fired"] = fired
            return event
        if pending and pending.get("reason") in {"step_into", "step_over"}:
            event.kind = "single_step"
            event.continue_status = ContinueStatus.DBG_CONTINUE
            event.extra["reason"] = pending.get("reason")
            context.disable_trap_flag()
            thread.set_context(context)
            event.cpu = context
            return event
        event.kind = "single_step"
        event.continue_status = ContinueStatus.DBG_EXCEPTION_NOT_HANDLED
        return event

    def _on_guard_page(self, event: DebugEvent) -> DebugEvent:
        info = event.raw.u.Exception.ExceptionRecord.ExceptionInformation
        fault = int(info[1]) if event.raw.u.Exception.ExceptionRecord.NumberParameters >= 2 else int(event.address or 0)
        access_type = int(info[0]) if event.raw.u.Exception.ExceptionRecord.NumberParameters >= 1 else 0
        page_bps = self.breakpoints.memory_on_page(fault)
        bp = self.breakpoints.memory_hit(fault)
        thread = event.thread
        event.continue_status = ContinueStatus.DBG_CONTINUE
        if not page_bps:
            return event
        access = {0: "read", 1: "write", 8: "execute"}.get(access_type, "read")
        if bp:
            if not self._memory_access_matches(bp, access, thread):
                self._single_step_rearm_memory(thread, page_bps)
                event.cpu = thread.get_context()
                return event
            fired = bp.should_fire(event)
            event.kind = "breakpoint"
            event.breakpoint = bp
            event.address = fault
            event.cpu = thread.get_context()
            self._fill_watch_extra(event, bp, access=access, fault=fault)
            event.flush_context()
            self._single_step_rearm_memory(
                thread,
                page_bps,
                watch=bp,
                event=event,
                fired=fired,
            )
            event.cpu = thread.get_context()
            return event
        self._single_step_rearm_memory(thread, page_bps)
        event.cpu = thread.get_context()
        return event

    def _memory_access_matches(self, bp: Breakpoint, access: str, thread: Thread) -> bool:
        wanted = bp.access or "write"
        if wanted in {"readwrite", "access"}:
            return True
        if wanted == access:
            return True
        try:
            decoded = decode_x64(self.process.memory.read(thread.get_context().rip, 16))
            if decoded.mem_access in {wanted, "readwrite"} and wanted != "execute":
                return True
            if wanted == "execute" and decoded.mem_access == "execute":
                return access == "execute"
        except Exception:
            pass
        return False

    def _fill_watch_extra(self, event: DebugEvent, bp: Breakpoint, *, access: str, fault: int) -> None:
        event.extra["access"] = access
        event.extra["fault_address"] = fault
        event.extra["fault_rip"] = event.context.rip if event.context else None
        old_value = bp.last_value
        try:
            current = self.process.memory.read(bp.address, bp.size, lift_guards=False)
        except Exception:
            current = old_value
        if bp.kind == "memory":
            event.extra["old_value"] = current
            event.extra["new_value"] = current
            bp.last_value = current
        else:
            event.extra["old_value"] = old_value or current
            event.extra["new_value"] = current
            bp.last_value = current

    def _finish_breakpoint(self, event: DebugEvent, bp: Breakpoint, fired: bool) -> None:
        event.extra["fired"] = fired
        if not fired:
            return
        if bp.action == "log":
            message = f"breakpoint {bp.name or bp.kind} at 0x{bp.address:X} hits={bp.hit_count}"
            logger.info(message)
            event.extra["log"] = message
        if bp.callback:
            bp.callback(event)
        if bp.break_on_return and event.thread is not None:
            try:
                width = 4 if self.process.wow64 else 8
                raw = self.process.memory.read(event.thread.get_context().rsp, width)
                target = int.from_bytes(raw, "little")
                if target:
                    temp = Breakpoint(
                        address=target,
                        kind="software",
                        one_shot=True,
                        action=bp.action,
                        callback=bp.callback,
                        name=(bp.name or "return") + "_ret",
                        thread_id=event.thread.tid,
                        table=self.breakpoints,
                    )
                    self.breakpoints.temp_software[target] = temp
                    self.breakpoints._install_software(temp)
            except Exception as exc:
                logger.debug("break_on_return failed: %s", exc)
        if bp.action == "stop":
            event.extra["stop"] = True
            self._stop_flag = True

    def _single_step_rearm_memory(self, thread: Thread, breakpoints, watch=None, event=None, fired=False) -> None:
        if isinstance(breakpoints, Breakpoint):
            breakpoints = [breakpoints]
        context = thread.get_context()
        context.enable_trap_flag()
        thread.set_context(context)
        self._pending_step[thread.tid] = {
            "reason": "rearm_memory",
            "breakpoints": list(breakpoints),
            "watch": watch,
            "event": event,
            "fired": fired,
        }

    def _debug_image_name(self, remote_ptr, unicode: bool, file_handle) -> str:
        pointer_address = int(remote_ptr or 0)
        if pointer_address:
            try:
                stored = self.process.memory.read(pointer_address, 8)
                name_address = int.from_bytes(stored, "little")
                if name_address:
                    if unicode:
                        chars = self.process.memory.read(name_address, 512)
                        return chars.decode("utf-16le", errors="replace").split("\x00", 1)[0]
                    chars = self.process.memory.read(name_address, 512)
                    return chars.split(b"\x00", 1)[0].decode("mbcs", errors="replace")
            except Exception as exc:
                logger.debug("lpImageName read failed: %s", exc)
        if file_handle:
            buf = ctypes.create_unicode_buffer(32768)
            written = kernel32.kernel32.GetFinalPathNameByHandleW(
                int(file_handle), buf, len(buf), 0
            )
            if written:
                path = buf.value
                if path.startswith("\\\\?\\"):
                    path = path[4:]
                return path
        return ""

    def __enter__(self) -> "DebugSession":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.detach()
        if self._created_by_launch and self._launch_info:
            if self._launch_info.hThread:
                Handle(int(self._launch_info.hThread), owns=True).close()
            # process handle is owned by debug event; launch handles are extra refs
            if self._launch_info.hProcess:
                Handle(int(self._launch_info.hProcess), owns=True).close()
        self.process.close()


def attach(pid: int, *, kill_on_exit: bool = False, dump_on_exception: str | None = None) -> DebugSession:
    process = Process(pid)
    session = DebugSession(process, kill_on_exit=kill_on_exit, dump_on_exception=dump_on_exception)
    session.attach()
    return session


def launch(
    command,
    *,
    kill_on_exit: bool = False,
    current_directory: str | None = None,
    follow_children: bool = False,
    dump_on_exception: str | None = None,
) -> DebugSession:
    process = Process(0)
    session = DebugSession(
        process,
        kill_on_exit=kill_on_exit,
        follow_children=follow_children,
        dump_on_exception=dump_on_exception,
    )
    session._created_by_launch = True
    session._launch_command = command
    session._launch_directory = current_directory
    session._start_debug_thread(session._launch_on_thread)
    return session
