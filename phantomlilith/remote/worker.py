"""Loopback link between the broker and a worker running under another account.

Both sides prove knowledge of a per-worker token without sending it, so a
process that takes the port first cannot collect the token.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import secrets
from dataclasses import asdict

from phantomlilith.remote.broker import Backend
from phantomlilith.remote.client import RemoteClient
from phantomlilith.remote.config import AgentPolicy, ExecLimits
from phantomlilith.remote.protocol import (
    ProtocolError,
    RemoteError,
    encode_message,
    parse_request,
    read_message,
)

HOST = "127.0.0.1"
HANDSHAKE_SECONDS = 5


def _proof(token: bytes, role: str, broker_nonce: str, worker_nonce: str) -> str:
    text = f"phantomlilith:{role}:{broker_nonce}:{worker_nonce}".encode("ascii")
    return hmac.new(token, text, hashlib.sha256).hexdigest()


def _check_proof(message: dict, expected: str) -> None:
    proof = message.get("proof")
    if not isinstance(proof, str) or not hmac.compare_digest(proof.encode(), expected.encode()):
        raise ProtocolError("worker authentication failed")


def _nonce(message: dict) -> str:
    value = message.get("nonce")
    if not isinstance(value, str) or len(value) != 64 or not value.isascii():
        raise ProtocolError("invalid nonce")
    return value


def _check_token(token: bytes) -> bytes:
    if len(token) < 32:
        raise ValueError("worker token must be at least 32 bytes")
    return token


class WorkerServer:
    def __init__(self, backend: Backend, token: bytes) -> None:
        self._backend = backend
        self._token = _check_token(token)
        self._server: asyncio.Server | None = None
        self._active: asyncio.Task | None = None
        self._requests: dict[str, set[asyncio.Task]] = {}

    @property
    def port(self) -> int:
        assert self._server is not None
        return int(self._server.sockets[0].getsockname()[1])

    async def start(self, port: int) -> None:
        self._server = await asyncio.start_server(self._serve, HOST, port)

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
        if self._active is not None:
            self._active.cancel()
            await asyncio.gather(self._active, return_exceptions=True)

    async def _handshake(self, reader, writer) -> None:
        nonce = secrets.token_hex(32)
        hello, _ = await read_message(reader)
        peer = _nonce(hello)
        writer.write(
            encode_message({"nonce": nonce, "proof": _proof(self._token, "worker", peer, nonce)})
        )
        answer, _ = await read_message(reader)
        _check_proof(answer, _proof(self._token, "broker", peer, nonce))

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await asyncio.wait_for(self._handshake(reader, writer), HANDSHAKE_SECONDS)
        except (OSError, EOFError, asyncio.TimeoutError, ProtocolError):
            writer.close()
            return
        if self._active is not None:
            writer.close()
            return
        self._active = asyncio.current_task()
        lock = asyncio.Lock()
        control: set[asyncio.Task] = set()
        try:
            while True:
                # The broker sends keepalives, so silence means it is gone.
                message, blob = await asyncio.wait_for(read_message(reader), 60)
                request_id, method, params = parse_request(message)
                task = asyncio.create_task(
                    self._respond(writer, lock, request_id, method, params, blob)
                )
                session = params.get("session")
                group = control
                if method == "worker.call" and isinstance(session, str):
                    group = self._requests.setdefault(session, set())
                group.add(task)
                task.add_done_callback(group.discard)
        except (OSError, EOFError, asyncio.TimeoutError, ProtocolError):
            pass
        finally:
            for task in list(control):
                task.cancel()
            await asyncio.gather(
                *(self._close(session) for session in list(self._requests)),
                return_exceptions=True,
            )
            self._active = None
            writer.close()

    async def _close(self, session: str) -> None:
        tasks = list(self._requests.get(session, ()))
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await self._backend.close_session(session)
        self._requests.pop(session, None)

    async def _respond(self, writer, lock, request_id, method, params, blob) -> None:
        body = b""
        try:
            result, body = await self._dispatch(method, params, blob)
            data = encode_message({"id": request_id, "ok": True, "result": result}, body)
        except RemoteError as exc:
            error = {"code": exc.code, "message": exc.message}
            data = encode_message({"id": request_id, "ok": False, "error": error})
        except Exception:
            error = {"code": "internal", "message": "the operation failed"}
            data = encode_message({"id": request_id, "ok": False, "error": error})
        try:
            async with lock:
                writer.write(data)
                await writer.drain()
        except OSError:
            pass

    async def _dispatch(self, method: str, params: dict, blob: bytes) -> tuple[object, bytes]:
        if method == "session.ping":
            return {}, b""
        if method == "worker.close":
            await self._close(params["session"])
            return {}, b""
        if method != "worker.call":
            raise RemoteError("unavailable", "unknown worker method")
        raw = params["agent"]
        agent = AgentPolicy(
            name=raw["name"],
            cert_sha256=raw["cert_sha256"],
            vm=raw["vm"],
            permissions=frozenset(raw["permissions"]),
            exec_limits=ExecLimits(**raw["exec_limits"]),
        )
        return await self._backend.call(
            params["session"], agent, params["method"], params["params"], blob
        )


class WorkerLink:
    """Broker-side backend that forwards calls to a :class:`WorkerServer`."""

    def __init__(self, port: int, token: bytes) -> None:
        self._port = port
        self._token = _check_token(token)
        self._client: RemoteClient | None = None
        self._lock = asyncio.Lock()

    async def _connect(self) -> RemoteClient:
        async with self._lock:
            if self._client is not None and not self._client.closed:
                return self._client
            writer = None
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(HOST, self._port), HANDSHAKE_SECONDS
                )
                await asyncio.wait_for(self._handshake(reader, writer), HANDSHAKE_SECONDS)
            except (OSError, EOFError, asyncio.TimeoutError, ProtocolError):
                if writer is not None:
                    writer.close()
                raise RemoteError("unavailable", "the worker is not available") from None
            self._client = RemoteClient(reader, writer)
            return self._client

    async def _handshake(self, reader, writer) -> None:
        nonce = secrets.token_hex(32)
        writer.write(encode_message({"nonce": nonce}))
        answer, _ = await read_message(reader)
        peer = _nonce(answer)
        _check_proof(answer, _proof(self._token, "worker", nonce, peer))
        writer.write(encode_message({"proof": _proof(self._token, "broker", nonce, peer)}))
        await writer.drain()

    async def call(
        self, session: str, agent: AgentPolicy, method: str, params: dict, blob: bytes
    ) -> tuple[object, bytes]:
        client = await self._connect()
        policy = asdict(agent)
        policy["permissions"] = sorted(agent.permissions)
        request = {"session": session, "agent": policy, "method": method, "params": params}
        try:
            return await client.call("worker.call", request, blob)
        except OSError:
            raise RemoteError("unavailable", "the worker disconnected") from None

    async def close_session(self, session: str) -> None:
        client = self._client
        # A worker closes all of its sessions when the link drops.
        if client is None or client.closed:
            return
        try:
            await asyncio.wait_for(client.call("worker.close", {"session": session}), 20)
        except (asyncio.TimeoutError, RemoteError):
            await client.close()
            raise
        except OSError:
            pass

    async def close(self) -> None:
        if self._client is not None:
            await self._client.close()
