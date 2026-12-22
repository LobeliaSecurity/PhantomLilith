# PhantomLilith

Windows 64-bit user-mode debugger implemented with the Python standard library and ctypes.

Current version: 0.1.0

## Installation

```bash
pip install git+https://github.com/LobeliaSecurity/PhantomLilith.git
```

## Example

```python
import phantomlilith

def on_hit(event):
    cpu = event.context
    print(f"hit {event.breakpoint.name} rip={cpu.rip:#x} rax={cpu.rax:#x}")
    cpu.rax += 1

proc = phantomlilith.find_process("notepad.exe")
with phantomlilith.attach(proc.pid) as session:
    ntdll = session.process.modules["ntdll.dll"]
    session.breakpoints.software(ntdll.export("NtClose"), on_hit, name="NtClose")
    session.run()
```

Launch a process under the debugger:

```python
import sys
import phantomlilith

with phantomlilith.launch([sys.executable, "-c", "import time; time.sleep(5)"]) as session:
    print(session.process)
    print(hex(session.process.resolve("ntdll.dll!NtClose")))
    print(hex(session.process.resolve("ntdll.dll+0x1000")))
    session.run()
```

Inspect a process without attaching a debugger:

```python
import os
import phantomlilith

with phantomlilith.open_process(os.getpid()) as process:
    print(process.modules["ntdll.dll"])
    print(process.peb.command_line)
    print(process.memory.read(process.image_base, 2))
    print(process.memory.search("4D 5A", start=process.image_base, size=2))
```

Search, rescan, and async helpers:

```python
import asyncio

hits = process.memory.search(b"MZ", max_hits=8, executable=True)
hits = process.memory.rescan(hits, compare="unchanged")
hits = asyncio.run(process.memory.search_async("4D 5A ?? 00", max_hits=4))
```


## Why a pure Python debugger?

The goal is a debugger that is easy to set up, easy to change, and easy to share, without a native build step.

The main reason is simply that we wanted to build our own debugger.
