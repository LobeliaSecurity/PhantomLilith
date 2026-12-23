"""File transfer limited to ``root/<agent>``."""

from __future__ import annotations

import asyncio
import ctypes
import msvcrt
import os
import re
from pathlib import Path

from phantomlilith.api import kernel32
from phantomlilith.errors import Win32Error
from phantomlilith.remote.config import AgentPolicy
from phantomlilith.remote.protocol import RemoteError

MAX_READ = 8 * 1024 * 1024
MAX_FILE = 1024 * 1024 * 1024
MAX_ENTRIES = 1000
_DEVICE = re.compile(r"(con|prn|aux|nul|conin\$|conout\$|com[0-9¹²³]|lpt[0-9¹²³])(\..*)?", re.I)
_FORBIDDEN = re.compile(r'[\x00-\x1f<>:"|?*]')


def _parts(value: object) -> list[str]:
    if not isinstance(value, str) or len(value) > 1024:
        raise RemoteError("invalid", "path must be a string")
    parts = value.replace("\\", "/").split("/") if value else []
    for part in parts:
        if (
            part in ("", ".", "..")
            or part[-1] in ". "
            or _FORBIDDEN.search(part)
            or _DEVICE.fullmatch(part.strip())
        ):
            raise RemoteError("invalid", "path must be a plain relative path")
    return parts


def _check_open_file(file, root: Path) -> None:
    """Check the opened file itself: a junction may have been swapped in."""
    buffer = ctypes.create_unicode_buffer(32768)
    size = kernel32.kernel32.GetFinalPathNameByHandleW(
        msvcrt.get_osfhandle(file.fileno()), buffer, len(buffer), 0
    )
    if not size:
        raise Win32Error.from_last_error("GetFinalPathNameByHandleW")
    path = buffer.value
    if path.startswith("\\\\?\\UNC\\"):
        path = "\\\\" + path[8:]
    elif path.startswith("\\\\?\\"):
        path = path[4:]
    if not Path(path).is_relative_to(root):
        raise RemoteError("denied", "the path leaves the work folder")


def _integer(params: dict, name: str, default: int, maximum: int) -> int:
    value = params.get(name, default)
    if type(value) is not int or not 0 <= value <= maximum:
        raise RemoteError("invalid", f"{name} must be from 0 to {maximum}")
    return value


class FilesBackend:
    def __init__(self, root: str | Path) -> None:
        self._root = Path(root)

    async def call(
        self, session: str, agent: AgentPolicy, method: str, params: dict, blob: bytes
    ) -> tuple[object, bytes]:
        operation = {
            "files.list": self._list,
            "files.read": self._read,
            "files.write": self._write,
        }.get(method)
        if operation is None:
            raise RemoteError("unavailable", "unknown files method")
        try:
            return await asyncio.to_thread(operation, agent, params, blob)
        except FileNotFoundError:
            raise RemoteError("not_found", "the path does not exist") from None
        except OSError as exc:
            raise RemoteError("io", exc.strerror or "the file operation failed") from None

    async def close_session(self, session: str) -> None:
        pass

    def _resolve(self, agent: AgentPolicy, value: object) -> tuple[Path, Path]:
        parts = _parts(value)
        folder = self._root / agent.name
        folder.mkdir(parents=True, exist_ok=True)
        root = folder.resolve(strict=True)
        target = root.joinpath(*parts)
        if not target.resolve().is_relative_to(root):
            raise RemoteError("denied", "the path leaves the work folder")
        return root, target

    def _list(self, agent: AgentPolicy, params: dict, _blob: bytes) -> tuple[dict, bytes]:
        _, folder = self._resolve(agent, params.get("path", ""))
        entries = []
        truncated = False
        with os.scandir(folder) as items:
            for item in items:
                if len(entries) >= MAX_ENTRIES:
                    truncated = True
                    break
                info = item.stat(follow_symlinks=False)
                kind = "directory" if item.is_dir(follow_symlinks=False) else "file"
                entries.append({"name": item.name, "type": kind, "size": info.st_size})
        return {"entries": entries, "truncated": truncated}, b""

    def _read(self, agent: AgentPolicy, params: dict, _blob: bytes) -> tuple[dict, bytes]:
        offset = _integer(params, "offset", 0, MAX_FILE)
        length = _integer(params, "length", MAX_READ, MAX_READ)
        root, path = self._resolve(agent, params.get("path"))
        with open(path, "rb") as file:
            _check_open_file(file, root)
            size = os.fstat(file.fileno()).st_size
            file.seek(offset)
            data = file.read(length)
        return {"size": size, "next": offset + len(data), "eof": offset + len(data) >= size}, data

    def _write(self, agent: AgentPolicy, params: dict, blob: bytes) -> tuple[dict, bytes]:
        """Offset 0 replaces the file. Other offsets must continue an existing file."""
        offset = _integer(params, "offset", 0, MAX_FILE - len(blob))
        root, path = self._resolve(agent, params.get("path"))
        if path == root:
            raise RemoteError("invalid", "path must name a file")
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            file = open(path, "r+b")
        except FileNotFoundError:
            if offset:
                raise
            file = open(path, "x+b")
        with file:
            # Verify before changing any content.
            _check_open_file(file, root)
            if offset > os.fstat(file.fileno()).st_size:
                raise RemoteError("invalid", "offset is past the end of the file")
            file.seek(offset)
            file.truncate()
            file.write(blob)
        return {"next": offset + len(blob)}, b""


class CombinedBackend:
    """Route calls by method prefix so one worker can host several backends."""

    def __init__(self, backends: dict) -> None:
        self._backends = backends

    async def call(
        self, session: str, agent: AgentPolicy, method: str, params: dict, blob: bytes
    ) -> tuple[object, bytes]:
        backend = self._backends.get(method.split(".", 1)[0])
        if backend is None:
            raise RemoteError("unavailable", "the operation is not available")
        return await backend.call(session, agent, method, params, blob)

    async def close_session(self, session: str) -> None:
        results = await asyncio.gather(
            *(backend.close_session(session) for backend in self._backends.values()),
            return_exceptions=True,
        )
        for result in results:
            if isinstance(result, BaseException):
                raise result
