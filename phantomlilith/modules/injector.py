import phantomlilith.modules.debugger
import phantomlilith.modules.walker
import phantomlilith.modules.util
import phantomlilith.defines
import traceback
import ctypes


class UnsetSoftwareBreakpoint(Exception):
    pass


class DetachInjector(Exception):
    pass


class SoftwareBreakpointInjector(phantomlilith.modules.debugger.Engine):
    def __init__(self) -> None:
        super().__init__()
        self.memoryWalker = phantomlilith.modules.walker.MemoryWalker()
        self.injections = {}

    def __del__(self):
        self.detach()

    def run(self, pid):
        if self.attach(pid):
            self.memoryWalker.openProcess(pid)
            print("[CTRL + C] -> Exit.")
            try:
                self.debugLoop()
            except KeyboardInterrupt:
                print("SoftwareBreakpointInjector:", "Leaving...")

    def onCreateProcess(self):
        super().onCreateProcess()
        self.injector()

    def onBreakpoint(self):
        exceptionAddress = int(
            self.lpDebugEvent.u.Exception.ExceptionRecord.ExceptionAddress
        )
        if exceptionAddress in self.injections:
            try:
                hThread = phantomlilith.modules.util.openThread(
                    self.lpDebugEvent.dwThreadId
                )
                if hThread:
                    thread_context = phantomlilith.modules.util.getThreadContext(
                        hThread
                    )
                    if thread_context:
                        thread_context.Rip -= 0x01
                        try:
                            self.injections[exceptionAddress](
                                ctypes.pointer(thread_context).contents
                            )
                        except DetachInjector:
                            print("SoftwareBreakpointInjector:", "Detaching...")
                            self.injections.pop(exceptionAddress, None)
                            phantomlilith.modules.util.setThreadContext(
                                hThread, thread_context
                            )
                            phantomlilith.modules.util.closeHandle(hThread)
                            for address in set(self.injections) | {exceptionAddress}:
                                if address in self.memoryWalker.changeHistory:
                                    self.memoryWalker.write(
                                        address,
                                        self.memoryWalker.changeHistory[address][0],
                                        noLogging=True,
                                    )
                            self.injections.clear()
                            ctypes.windll.kernel32.ContinueDebugEvent(
                                self.lpDebugEvent.dwProcessId,
                                self.lpDebugEvent.dwThreadId,
                                phantomlilith.defines.ContinueStatus.DBG_CONTINUE,
                            )
                            self.detach()
                            return None
                        except UnsetSoftwareBreakpoint:
                            print(
                                "SoftwareBreakpointInjector:",
                                "Removing breakpoint at:",
                                hex(exceptionAddress),
                            )
                            self.injections.pop(exceptionAddress)
                            phantomlilith.modules.util.setThreadContext(
                                hThread, thread_context
                            )
                            phantomlilith.modules.util.closeHandle(hThread)
                            self.memoryWalker.write(
                                exceptionAddress,
                                self.memoryWalker.changeHistory[exceptionAddress][0],
                                noLogging=True,
                            )
                            ctypes.windll.kernel32.ContinueDebugEvent(
                                self.lpDebugEvent.dwProcessId,
                                self.lpDebugEvent.dwThreadId,
                                phantomlilith.defines.ContinueStatus.DBG_CONTINUE,
                            )
                            return None

                        phantomlilith.modules.util.setThreadContext(
                            hThread, thread_context
                        )
                    phantomlilith.modules.util.closeHandle(hThread)

                self.memoryWalker.write(
                    exceptionAddress,
                    self.memoryWalker.changeHistory[exceptionAddress][0],
                    noLogging=True,
                )
                ctypes.windll.kernel32.ContinueDebugEvent(
                    self.lpDebugEvent.dwProcessId,
                    self.lpDebugEvent.dwThreadId,
                    phantomlilith.defines.ContinueStatus.DBG_CONTINUE,
                )
                self.memoryWalker.write(exceptionAddress, b"\xcc", noLogging=True)
                return None
            except:
                traceback.print_exc()

        else:
            return phantomlilith.defines.ContinueStatus.DBG_EXCEPTION_NOT_HANDLED

    def continueDebugEvent(self):
        ctypes.windll.kernel32.ContinueDebugEvent(
            self.lpDebugEvent.dwProcessId,
            self.lpDebugEvent.dwThreadId,
            phantomlilith.defines.ContinueStatus.DBG_CONTINUE,
        )

    def set(self, address: int):
        def _setInjection(func):
            self.injections[address] = func

        return _setInjection

    def injector(self):
        for inject_address in self.injections:
            print(
                "SoftwareBreakpointInjector:",
                f"Setting injection at: {hex(inject_address)} {self.injections[inject_address].__name__}",
            )
            if self.memoryWalker.write(inject_address, b"\xcc"):
                print(" -> Success")
            else:
                print(" -> Failed")


class JmpInjector:
    def __init__(self) -> None:
        pass

    def inject(self, inject_address, return_address, binary_code):
        # 48BA 0000000000000000 mov r10, < JMP Address >
        # 41FF E2 jmp r10
        # ~
        # 48BA 0000000000000000 mov r10, < Inject Address >
        # 41FF E2 jmp r10
        pass
