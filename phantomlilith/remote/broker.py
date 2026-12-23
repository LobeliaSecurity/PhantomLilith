"""Guest-side broker: authentication, authorization, revocation, and audit."""

from __future__ import annotations

import asyncio
import hashlib
import json
import ssl
import time
import uuid
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from phantomlilith.remote.config import (
    AgentPolicy,
    ConfigError,
    RemoteConfig,
    normalize_fingerprint,
    parse_config,
)
from phantomlilith.remote.protocol import (
    ProtocolError,
    RemoteError,
    encode_message,
    parse_request,
    read_message,
)

# Every method exposed to agents must be listed here with its permission.
METHOD_PERMISSIONS = {
    "screen.capture": "view",
    "screen.windows": "view",
    "input.acquire": "input",
    "input.renew": "input",
    "input.release": "input",
    "input.action": "input",
    "exec.start": "exec",
    "exec.output": "exec",
    "exec.stdin": "exec",
    "exec.cancel": "exec",
    "exec.wait": "exec",
    "files.list": "files.read",
    "files.read": "files.read",
    "files.write": "files.write",
    "clipboard.get": "clipboard",
    "clipboard.set": "clipboard",
}

IDLE_SECONDS = 60.0
WRITE_SECONDS = 30.0
MAX_SESSIONS = 32
MAX_IN_FLIGHT = 16


class Backend(Protocol):
    """Implemented by the desktop and exec workers."""

    async def call(
        self, session: str, agent: AgentPolicy, method: str, params: dict, blob: bytes
    ) -> tuple[object, bytes]: ...

    async def close_session(self, session: str) -> None:
        """Stop the session's jobs and release its input. Later calls must be refused."""


class AuditLog:
    """Metadata only: request parameters and results are never recorded."""

    def __init__(self, path: str | Path | None = None, *, capacity: int = 10000) -> None:
        self.boot_id = uuid.uuid4().hex
        self._entries: deque[dict] = deque(maxlen=capacity)
        self._sequence = 0
        self._file = open(path, "a", encoding="utf-8") if path is not None else None

    def write(self, agent: str | None, session: str, action: str, outcome: str) -> None:
        self._sequence += 1
        entry = {
            "seq": self._sequence,
            "boot": self.boot_id,
            "time": time.time(),
            "agent": agent,
            "session": session,
            "action": action,
            "outcome": outcome,
        }
        self._entries.append(entry)
        if self._file is not None:
            self._file.write(json.dumps(entry, ensure_ascii=False) + "\n")
            self._file.flush()

    def read(self, after: int, limit: int = 500) -> dict:
        oldest = self._entries[0]["seq"] if self._entries else self._sequence + 1
        entries = [entry for entry in self._entries if entry["seq"] > after][:limit]
        return {
            "boot": self.boot_id,
            "entries": entries,
            "lost": max(0, oldest - after - 1),
            "last": self._sequence,
        }

    def close(self) -> None:
        if self._file is not None:
            self._file.close()
            self._file = None


@dataclass(eq=False)
class _Session:
    fingerprint: str
    agent: str | None
    writer: asyncio.StreamWriter
    task: asyncio.Task
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    requests: set[asyncio.Task] = field(default_factory=set)


class Broker:
    def __init__(
        self,
        config: RemoteConfig,
        vm: str,
        admin_sha256: str,
        context: ssl.SSLContext,
        *,
        backends: dict[str, Backend] | None = None,
        audit: AuditLog | None = None,
        save_policy: Callable[[RemoteConfig], None] | None = None,
    ) -> None:
        if context.verify_mode != ssl.CERT_REQUIRED:
            raise ValueError("broker requires client certificates")
        self._vm = vm
        self._admin = normalize_fingerprint(admin_sha256)
        self._check_policy(config)
        self._config = config
        self._context = context
        self._backends = backends or {}
        self.audit = audit or AuditLog()
        self._save_policy = save_policy
        self._sessions: set[_Session] = set()
        self._server: asyncio.Server | None = None

    @property
    def port(self) -> int:
        assert self._server is not None
        return int(self._server.sockets[0].getsockname()[1])

    async def start(self, host: str, port: int) -> None:
        self._server = await asyncio.start_server(
            self._serve, host, port, ssl=self._context, ssl_handshake_timeout=10
        )

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
        await self._disconnect(list(self._sessions))
        if self._server is not None:
            await self._server.wait_closed()
            self._server = None
        self.audit.close()

    async def update_policy(self, config: RemoteConfig) -> None:
        """Apply a policy and drop every session whose own policy changed."""
        self._check_policy(config)
        if self._save_policy is not None:
            self._save_policy(config)
        old, self._config = self._config, config
        await self._disconnect(
            [
                session
                for session in self._sessions
                if session.agent is not None
                and old.agents.get(session.agent) != config.agents.get(session.agent)
            ]
        )

    def _check_policy(self, config: RemoteConfig) -> None:
        if config.agent_for_certificate(self._admin) is not None:
            raise ConfigError("the admin certificate cannot also be an agent certificate")

    async def _disconnect(self, sessions: list[_Session]) -> None:
        for session in sessions:
            session.task.cancel()
        await asyncio.gather(*(session.task for session in sessions), return_exceptions=True)

    def _agent(self, fingerprint: str) -> AgentPolicy | None:
        agent = self._config.agent_for_certificate(fingerprint)
        return agent if agent is not None and agent.vm == self._vm else None

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        tls = writer.get_extra_info("ssl_object")
        certificate = tls.getpeercert(binary_form=True)
        fingerprint = hashlib.sha256(certificate).hexdigest()
        agent = self._agent(fingerprint)
        if fingerprint != self._admin and agent is None:
            self.audit.write(None, "", "connect", "denied:unregistered")
            writer.close()
            return
        if agent is not None and len(self._sessions) >= MAX_SESSIONS:
            self.audit.write(agent.name, "", "connect", "denied:busy")
            writer.close()
            return
        session = _Session(
            fingerprint, agent.name if agent else None, writer, asyncio.current_task()
        )
        self._sessions.add(session)
        self.audit.write(session.agent or "admin", session.id, "connect", "ok")
        expires = ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"])
        try:
            while True:
                remaining = expires - time.time()
                if remaining <= 0:
                    break
                message, blob = await asyncio.wait_for(
                    read_message(reader), min(IDLE_SECONDS, remaining)
                )
                request_id, method, params = parse_request(message)
                if len(session.requests) >= MAX_IN_FLIGHT:
                    raise ProtocolError("too many concurrent requests")
                task = asyncio.create_task(
                    self._respond(session, request_id, method, params, blob)
                )
                session.requests.add(task)
                task.add_done_callback(session.requests.discard)
        except (OSError, EOFError, asyncio.TimeoutError, ProtocolError):
            pass
        finally:
            await self._cleanup(session)

    async def _cleanup(self, session: _Session) -> None:
        requests = list(session.requests)
        for task in requests:
            task.cancel()
        await asyncio.gather(*requests, return_exceptions=True)
        backends = list({id(item): item for item in self._backends.values()}.values())
        results = await asyncio.gather(
            *(backend.close_session(session.id) for backend in backends), return_exceptions=True
        )
        failed = any(isinstance(item, BaseException) for item in results)
        self._sessions.discard(session)
        self.audit.write(
            session.agent or "admin",
            session.id,
            "disconnect",
            "error:cleanup" if failed else "ok",
        )
        session.writer.close()

    async def _respond(
        self, session: _Session, request_id: int, method: str, params: dict, blob: bytes
    ) -> None:
        result: object = None
        body = b""
        error: RemoteError | None = None
        try:
            result, body = await self._dispatch(session, method, params, blob)
            data = encode_message({"id": request_id, "ok": True, "result": result}, body)
        except RemoteError as exc:
            error = exc
        except Exception:
            error = RemoteError("internal", "the operation failed")
        known = method in METHOD_PERMISSIONS or method in {
            "session.ping",
            "session.info",
            "audit.read",
            "policy.update",
        }
        if method not in {"session.ping", "audit.read"} or error is not None:
            self.audit.write(
                session.agent or "admin",
                session.id,
                # Do not let callers put arbitrary text in the log.
                method if known else "unknown",
                f"error:{error.code}" if error else "ok",
            )
        if error is not None:
            data = encode_message(
                {
                    "id": request_id,
                    "ok": False,
                    "error": {"code": error.code, "message": error.message},
                }
            )
        try:
            async with session.lock:
                session.writer.write(data)
                await asyncio.wait_for(session.writer.drain(), WRITE_SECONDS)
        except (OSError, asyncio.TimeoutError):
            session.writer.transport.abort()

    async def _dispatch(
        self, session: _Session, method: str, params: dict, blob: bytes
    ) -> tuple[object, bytes]:
        if method == "session.ping":
            return {}, b""
        if session.agent is None:
            return await self._admin_call(method, params), b""
        agent = self._agent(session.fingerprint)
        if agent is None:
            raise RemoteError("denied", "the agent is not registered")
        if method == "session.info":
            return {"agent": agent.name, "permissions": sorted(agent.permissions)}, b""
        permission = METHOD_PERMISSIONS.get(method)
        if permission is None or not agent.allows(permission):
            raise RemoteError("denied", "the operation is not permitted")
        backend = self._backends.get(method.split(".", 1)[0])
        if backend is None:
            raise RemoteError("unavailable", "the worker is not available")
        return await backend.call(session.id, agent, method, params, blob)

    async def _admin_call(self, method: str, params: dict) -> object:
        if method == "audit.read":
            after = params.get("after", 0)
            if type(after) is not int or after < 0:
                raise RemoteError("invalid", "after must be a non-negative integer")
            return self.audit.read(after)
        if method == "policy.update":
            try:
                config = parse_config(params.get("config"))
                await self.update_policy(config)
            except ConfigError as exc:
                raise RemoteError("invalid", str(exc)) from None
            return {}
        raise RemoteError("denied", "the operation is not permitted")
