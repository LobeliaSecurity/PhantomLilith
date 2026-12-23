"""End-to-end test: separate broker, exec worker, and two MCP processes on this PC."""

import json
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

try:
    from phantomlilith.remote import ca
except ImportError:
    ca = None

ROOT = Path(__file__).resolve().parents[1]
CLI = [sys.executable, "-m", "phantomlilith.remote"]


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Mcp:
    def __init__(self, test, options):
        self.process = subprocess.Popen(
            [*CLI, "mcp", *options], cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE
        )
        self.next_id = 0
        test.addCleanup(self.close)

    def close(self):
        self.process.stdin.close()
        try:
            self.process.wait(10)
        finally:
            self.process.kill()
            self.process.stdout.close()

    def request(self, method, params=None):
        self.next_id += 1
        message = {"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params or {}}
        self.process.stdin.write(json.dumps(message).encode() + b"\n")
        self.process.stdin.flush()
        return json.loads(self.process.stdout.readline())

    def tool(self, name, **arguments):
        return self.request("tools/call", {"name": name, "arguments": arguments})["result"]


@unittest.skipIf(ca is None, "cryptography is not installed")
class CliTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name)
        self.ca_pem = ca.create_ca(self.base / "ca")
        server = ca.issue_server(self.base / "ca", self.base / "server", "lab1", "127.0.0.1")
        self.certs = {
            name: ca.issue_client(self.base / "ca", self.base / name, name)
            for name in ("admin", "a", "b")
        }
        self.config = self.base / "config.json"
        self.write_config(a={"exec": True, "files.write": True}, b={"files.read": True})
        for name in ("desktop", "exec"):
            (self.base / f"{name}.token").write_bytes(name.encode() * 8)
        self.port, exec_port = free_port(), free_port()
        self.spawn(
            "exec-worker", port=exec_port, token=self.base / "exec.token", root=self.base / "work"
        )
        self.spawn(
            "broker",
            host="127.0.0.1",
            port=self.port,
            ca=self.ca_pem,
            cert=server.cert,
            key=server.key,
            config=self.config,
            vm="lab1",
            admin_sha256=self.certs["admin"].sha256,
            desktop_port=free_port(),
            desktop_token=self.base / "desktop.token",
            exec_port=exec_port,
            exec_token=self.base / "exec.token",
            audit=self.base / "guest-audit.jsonl",
        )
        for port in (exec_port, self.port):
            self.wait_port(port)

    def write_config(self, **agents):
        value = {
            "vms": {"lab1": {}},
            "agents": {
                name: {"cert_sha256": self.certs[name].sha256, "vm": "lab1", "permissions": granted}
                for name, granted in agents.items()
            },
        }
        self.config.write_text(json.dumps(value), encoding="utf-8")

    @staticmethod
    def options(**values):
        return [
            text
            for key, value in values.items()
            for text in ("--" + key.replace("_", "-"), str(value))
        ]

    def spawn(self, command, **options):
        process = subprocess.Popen([*CLI, command, *self.options(**options)], cwd=ROOT)

        def stop():
            process.kill()
            process.wait()

        self.addCleanup(stop)

    def wait_port(self, port):
        deadline = time.monotonic() + 15
        while True:
            try:
                socket.create_connection(("127.0.0.1", port), 1).close()
                return
            except OSError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.05)

    def identity(self, name):
        cert = self.certs[name]
        return self.options(
            host="127.0.0.1", port=self.port, ca=self.ca_pem, cert=cert.cert, key=cert.key
        )

    def run_cli(self, command, *options):
        return subprocess.run(
            [*CLI, command, *options], cwd=ROOT, check=True, capture_output=True, timeout=30
        )

    def test_two_agents_revocation_and_audit(self):
        first, second = Mcp(self, self.identity("a")), Mcp(self, self.identity("b"))
        self.assertEqual(
            first.request("initialize", {"protocolVersion": "2025-06-18"})["result"][
                "protocolVersion"
            ],
            "2025-06-18",
        )
        names = {tool["name"] for tool in second.request("tools/list")["result"]["tools"]}
        self.assertEqual(names, {"files_list", "files_read"})

        self.assertNotIn("isError", first.tool("files_write", path="x.txt", data="日本語"))
        code = "print(open('x.txt', encoding='utf-8').read() == '日本語')"
        started = first.tool("exec_start", argv=[sys.executable, "-X", "utf8", "-c", code])
        job = json.loads(started["content"][0]["text"])["job"]
        first.tool("exec_wait", job=job)
        output = first.tool("exec_output", job=job)
        self.assertEqual(output["content"][1]["text"].strip(), "True")

        # Each agent has its own folder, and permissions are enforced by the broker.
        self.assertTrue(second.tool("files_read", path="x.txt")["isError"])
        denied = second.tool("exec_start", argv=["cmd"])
        self.assertIn("denied", denied["content"][0]["text"])
        self.assertIn("denied", first.tool("vm_reset")["content"][0]["text"])

        self.write_config(b={"files.read": True})
        self.run_cli(
            "push-policy", *self.identity("admin"), "--config", str(self.config), "--vm", "lab1"
        )
        self.assertTrue(first.tool("exec_start", argv=["cmd"])["isError"])
        self.assertNotIn("isError", second.tool("files_list"))

        output = self.base / "host-audit.jsonl"
        for _ in range(2):
            self.run_cli("audit", *self.identity("admin"), "--output", str(output), "--once")
        entries = [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]
        sequence = [entry["seq"] for entry in entries]
        self.assertEqual(sequence, list(range(1, len(sequence) + 1)))
        self.assertIn(("b", "exec.start", "error:denied"), {
            (entry["agent"], entry["action"], entry["outcome"]) for entry in entries
        })


if __name__ == "__main__":
    unittest.main()
