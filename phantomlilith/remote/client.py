"""Async client for the broker."""

from __future__ import annotations

import asyncio
import ssl

from phantomlilith.remote.protocol import RemoteError, encode_message, read_message

KEEPALIVE_SECONDS = 15.0


class RemoteClient:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._reader = reader
        self._writer = writer
        self._pending: dict[int, asyncio.Future] = {}
        self._next_id = 0
        self._closed = False
        self._write_lock = asyncio.Lock()
        self._tasks = [
            asyncio.create_task(self._read_loop()),
            asyncio.create_task(self._keepalive()),
        ]

    @property
    def closed(self) -> bool:
        return self._closed

    @classmethod
    async def connect(cls, host: str, port: int, context: ssl.SSLContext) -> "RemoteClient":
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=context), 15
        )
        return cls(reader, writer)

    async def call(self, method: str, params: dict | None = None, blob: bytes = b"") -> tuple:
        """Return ``(result, blob)`` or raise :class:`RemoteError`."""
        if self._closed:
            raise ConnectionError("connection is closed")
        self._next_id += 1
        request_id = self._next_id
        data = encode_message({"id": request_id, "method": method, "params": params or {}}, blob)
        future = asyncio.get_running_loop().create_future()
        self._pending[request_id] = future
        try:
            async with self._write_lock:
                self._writer.write(data)
                await self._writer.drain()
            return await future
        finally:
            self._pending.pop(request_id, None)

    async def _read_loop(self) -> None:
        try:
            while True:
                message, blob = await read_message(self._reader)
                future = self._pending.get(message.get("id"))
                if future is None or future.done():
                    continue
                if message.get("ok") is True:
                    future.set_result((message.get("result"), blob))
                else:
                    error = message.get("error") or {}
                    future.set_exception(
                        RemoteError(str(error.get("code")), str(error.get("message")))
                    )
        except Exception:
            pass
        finally:
            self._closed = True
            for future in self._pending.values():
                if not future.done():
                    future.set_exception(ConnectionError("connection was closed"))
            self._writer.close()

    async def _keepalive(self) -> None:
        try:
            while not self._closed:
                await asyncio.sleep(KEEPALIVE_SECONDS)
                await self.call("session.ping")
        except (OSError, RemoteError):
            pass

    async def close(self) -> None:
        self._closed = True
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self._writer.close()
        try:
            await self._writer.wait_closed()
        except (OSError, ssl.SSLError):
            pass

    async def __aenter__(self) -> "RemoteClient":
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.close()
