import asyncio
import json
import ssl
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

try:
    from phantomlilith.remote import ca
except ImportError:
    ca = None

from phantomlilith.remote.broker import Broker
from phantomlilith.remote.client import RemoteClient
from phantomlilith.remote.config import parse_config
from phantomlilith.remote.protocol import RemoteError
from phantomlilith.remote.tls import client_context, server_context


class FakeBackend:
    def __init__(self):
        self.calls = []
        self.closed = []

    async def call(self, session, agent, method, params, blob):
        self.calls.append((agent.name, method))
        if method == "exec.wait":
            await asyncio.Event().wait()
        return {"echo": params}, blob

    async def close_session(self, session):
        self.closed.append(session)


@unittest.skipIf(ca is None, "cryptography is not installed")
class BrokerTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.folder.cleanup)
        root = Path(cls.folder.name)
        cls.ca_dir = root / "ca"
        cls.ca_pem = ca.create_ca(cls.ca_dir)
        cls.server = ca.issue_server(cls.ca_dir, root / "server", "lab1", "127.0.0.1")
        cls.certs = {
            name: ca.issue_client(cls.ca_dir, root / name, name)
            for name in ("admin", "a", "b", "unknown")
        }
        cls.certs["expired"] = ca.issue_client(
            cls.ca_dir, root / "expired", "expired", lifetime=timedelta(minutes=-1)
        )
        cls.certs["server"] = cls.server
        other = ca.create_ca(root / "other-ca")
        cls.certs["foreign"] = ca.issue_client(other.parent, root / "foreign", "a")

    def policy(self, **permissions):
        agents = {
            name: {"cert_sha256": self.certs[name].sha256, "vm": "lab1", "permissions": granted}
            for name, granted in permissions.items()
        }
        return parse_config({"vms": {"lab1": {}}, "agents": agents})

    async def asyncSetUp(self):
        self.backend = FakeBackend()
        self.broker = Broker(
            self.policy(a={"exec": True}, b={"view": True}, expired={"exec": True}),
            "lab1",
            self.certs["admin"].sha256,
            server_context(self.ca_pem, self.server.cert, self.server.key),
            backends={"exec": self.backend, "screen": self.backend},
        )
        await self.broker.start("127.0.0.1", 0)
        self.addAsyncCleanup(self.broker.stop)

    async def connect(self, name):
        cert = self.certs[name]
        client = await RemoteClient.connect(
            "127.0.0.1", self.broker.port, client_context(self.ca_pem, cert.cert, cert.key)
        )
        self.addAsyncCleanup(client.close)
        return client

    async def assert_denied(self, client, method, params=None):
        with self.assertRaises(RemoteError) as caught:
            await client.call(method, params)
        self.assertEqual(caught.exception.code, "denied")

    async def test_allowed_call_round_trips(self):
        client = await self.connect("a")
        result, blob = await client.call("exec.start", {"x": 1}, b"data")
        self.assertEqual((result, blob), ({"echo": {"x": 1}}, b"data"))

    async def test_untrusted_certificates_are_rejected(self):
        for name in ("unknown", "expired", "foreign", "server"):
            with self.subTest(name), self.assertRaises((OSError, ssl.SSLError)):
                client = await self.connect(name)
                await client.call("session.info")
        self.assertEqual(self.backend.calls, [])

    async def test_client_certificate_is_required(self):
        context = ssl.create_default_context(cafile=str(self.ca_pem))
        with self.assertRaises((OSError, ssl.SSLError)):
            client = await RemoteClient.connect("127.0.0.1", self.broker.port, context)
            self.addAsyncCleanup(client.close)
            await client.call("session.info")

    async def test_permissions_are_enforced(self):
        client = await self.connect("b")
        await self.assert_denied(client, "exec.start")
        await self.assert_denied(client, "no.such.method")
        await self.assert_denied(client, "policy.update", {"config": {}})
        await self.assert_denied(client, "audit.read")
        self.assertEqual(self.backend.calls, [])

    async def test_revocation_only_disconnects_the_changed_agent(self):
        admin, first, second = [await self.connect(name) for name in ("admin", "a", "b")]
        waiting = asyncio.create_task(first.call("exec.wait"))
        while not self.backend.calls:
            await asyncio.sleep(0.01)
        policy = self.policy(b={"view": True}).for_vm("lab1")
        await admin.call("policy.update", {"config": policy})
        with self.assertRaises(ConnectionError):
            await asyncio.wait_for(waiting, 5)
        self.assertEqual(len(self.backend.closed), 1)
        await second.call("screen.capture")
        with self.assertRaises(OSError):
            client = await self.connect("a")
            await client.call("session.info")

    async def test_audit_does_not_contain_parameters(self):
        client, admin = await self.connect("a"), await self.connect("admin")
        await client.call("exec.start", {"command": "secret-value"})
        await self.assert_denied(client, "secret-method")
        log, _ = await admin.call("audit.read")
        self.assertIn("exec.start", [entry["action"] for entry in log["entries"]])
        self.assertNotIn("secret", json.dumps(log))


if __name__ == "__main__":
    unittest.main()
