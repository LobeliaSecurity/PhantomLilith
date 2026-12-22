from __future__ import annotations

import ctypes
from pathlib import Path

from phantomlilith.api import dbghelp, kernel32
from phantomlilith.defines import CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, GENERIC_WRITE
from phantomlilith.errors import Win32Error, check_bool, check_handle


def write_minidump(process, path, *, full: bool = False) -> Path:
    target = Path(path)
    handle = kernel32.kernel32.CreateFileW(
        str(target),
        GENERIC_WRITE,
        0,
        None,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        None,
    )
    if not handle or int(handle) == ctypes.c_void_p(-1).value:
        raise Win32Error.from_last_error("CreateFileW")
    file_handle = int(handle)
    dump_type = dbghelp.MiniDumpWithFullMemory if full else (
        dbghelp.MiniDumpWithDataSegs | dbghelp.MiniDumpWithHandleData | dbghelp.MiniDumpWithThreadInfo
    )
    try:
        check_bool(
            dbghelp.dbghelp.MiniDumpWriteDump(
                process.handle,
                int(process.pid),
                file_handle,
                dump_type,
                None,
                None,
                None,
            ),
            "MiniDumpWriteDump",
        )
    finally:
        kernel32.close_handle(file_handle)
    return target
