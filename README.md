# PhantomLilith

Windows 64-bit user-mode debugger implemented with the Python standard library and ctypes.

Current version: 0.1.0

## Installation

```bash
pip install git+https://github.com/LobeliaSecurity/PhantomLilith.git
```

## Breaking changes in the search / breakpoint API

- `MemoryMap.search()` / `rescan()` / `search_async()` now return `list[SearchHit]` instead of `list[int]`.
- Breakpoint helpers accept either a raw address or a symbol string such as `"ntdll.dll!NtClose"`.
- Search results keep module / section metadata, and scan state lives on `ScanSession`.

## Example

```python
import phantomlilith

def on_hit(event):
    cpu = event.context
    print(f"hit {event.breakpoint.name} rip={cpu.rip:#x} rax={cpu.rax:#x}")
    cpu.rax += 1

proc = phantomlilith.find_process("notepad.exe")
with phantomlilith.attach(proc.pid) as session:
    session.breakpoints.software("ntdll.dll!NtClose", on_hit, name="NtClose", action="log")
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
    hits = process.memory.search("4D 5A", start=process.image_base, size=2)
    print(hex(hits[0].address), hits[0].module)
```

Search, rescan, typed values, and async helpers:

```python
import asyncio

hits = process.memory.search(b"MZ", max_hits=8, executable=True)
hits = process.memory.rescan(hits, compare="unchanged")
hits = process.memory.search_value(100, type="u32", writable=True)
hits = process.memory.search_string("token", encoding="utf-16le")
hits = process.memory.search(b"MZ", module="ntdll.dll", section=".text")
hits = asyncio.run(process.memory.search_async("4D 5A ?? 00", max_hits=4))
print(hits[0].address, hits[0].preview)
```

Watch a search hit and stop on write:

```python
hits = process.memory.search_value(0xA1B2C3D4, type="u32", writable=True, max_hits=4)
session.breakpoints.watch_hits(hits, access="write", action="stop")
session.run()
print(session.last_event.extra.get("old_value"), session.last_event.extra.get("new_value"))
```

Window geometry, screenshots, and local frame capture:

```python
import phantomlilith

for monitor in phantomlilith.list_monitors():
    print(monitor.index, monitor.device, monitor.monitor_rect)

proc = phantomlilith.find_process("notepad.exe")
with phantomlilith.open_process(proc.pid) as process:
    window = process.windows()[0]
    print(window.title, window.window_rect, window.client_rect)
    frame = window.screenshot()
    frame.save("notepad.bmp")

for frame in phantomlilith.stream_frames(monitor=0, fps=5, max_frames=10):
    frame.save(f"frame_{frame.index:04d}.bmp")
```

Mouse and keyboard input for UI test automation. Coordinates are client-area relative by default:

```python
window.activate()
window.click(40, 40)
window.type_text("hello")
window.hotkey("ctrl", "s")
```

Pause automation when the user presses a key or moves the mouse. Injected `SendInput` events are ignored. `on_pause` and `resume_when` can inspect a screenshot before `ResumeGate.resume()`:

```python
baseline = window.screenshot()

def resume_when(event, gate):
    current = window.screenshot()
    return not current.diff(baseline)["changed"]

with phantomlilith.pause_on_user_input(resume_when=resume_when) as guard:
    window.click(40, 40)
    window.type_text("hello")
```

`ResumeGate` is promise-like: `gate.wait()`, `gate.then(callback)`, and `await gate.wait_async()`.

Wait for a window, capture with DXGI fallback, and inspect a stopped thread:

```python
window = phantomlilith.wait_window(title="Notepad", timeout=5)
window.wait_pixel_change(timeout=3)
frame = phantomlilith.screenshot(hwnd=window.hwnd, backend="auto")
frame.save("notepad.png")

thread = next(iter(session.process.threads.values()))
for frame in thread.stack():
    print(frame)
print(session.process.disassemble(thread.context.rip, 4)[0].text)
session.dump("crash.dmp")
```

GDI capture can return a black image for some hardware-accelerated windows. `backend="auto"` tries DXGI Desktop Duplication first. `SendInput` moves the real cursor and focus, so keep the desktop free while a test is running.


## Remote control for AI agents (experimental)

`phantomlilith.remote` lets local AI agents operate other Windows machines that have PhantomLilith installed, through MCP: screen capture, exclusive mouse and keyboard control, background commands, and file transfer. Agents authenticate with client certificates, and every permission is denied unless the config allows it.

You provide and isolate the target machine yourself, for example as a VM. See [docs/remote.md](docs/remote.md).

## Why a pure Python debugger?

The goal is a debugger that is easy to set up, easy to change, and easy to share, without a native build step.

The main reason is simply that we wanted to build our own debugger.
