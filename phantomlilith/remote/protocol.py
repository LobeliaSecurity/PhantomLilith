"""Bounded message framing: two big-endian u32 lengths, JSON object, binary blob."""

from __future__ import annotations

import asyncio
import json
import struct

from phantomlilith.errors import PhantomLilithError

MAX_JSON = 1024 * 1024
MAX_BLOB = 64 * 1024 * 1024
_HEADER = struct.Struct(">II")


class ProtocolError(PhantomLilithError):
    """The peer sent a malformed or oversized message."""


class RemoteError(PhantomLilithError):
    """An error that is safe to return to the remote caller."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


def encode_message(message: dict, blob: bytes = b"") -> bytes:
    data = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(data) > MAX_JSON or len(blob) > MAX_BLOB:
        raise ProtocolError("message is too large")
    return _HEADER.pack(len(data), len(blob)) + data + blob


async def read_message(reader: asyncio.StreamReader) -> tuple[dict, bytes]:
    json_size, blob_size = _HEADER.unpack(await reader.readexactly(_HEADER.size))
    if json_size > MAX_JSON or blob_size > MAX_BLOB:
        raise ProtocolError("message is too large")
    data = await reader.readexactly(json_size)
    blob = await reader.readexactly(blob_size)
    try:
        message = json.loads(data)
    except (ValueError, RecursionError) as exc:
        raise ProtocolError("message is not valid JSON") from exc
    if not isinstance(message, dict):
        raise ProtocolError("message must be an object")
    return message, blob


def parse_request(message: dict) -> tuple[int, str, dict]:
    request_id = message.get("id")
    method = message.get("method")
    params = message.get("params", {})
    if type(request_id) is not int or not isinstance(method, str) or not isinstance(params, dict):
        raise ProtocolError("invalid request")
    return request_id, method, params
