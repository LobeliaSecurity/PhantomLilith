"""Setup from nothing: add-target, add-agent, serve, and the printed MCP settings."""

import json
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from tests.test_remote_cli import CLI, ROOT, Mcp, ca, free_port


@unittest.skipIf(ca is None, "cryptography is not installed")
class SetupTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name) / "host"
        self.port = free_port()
        self.cli("add-target", "--dir", self.root, "--name", "pc1", "--ip", "127.0.0.1",
                 "--port", self.port)
        self.target = self.root / "targets" / "pc1"

    def cli(self, *arguments, check=True):
        return subprocess.run(
            [*CLI, *map(str, arguments)], cwd=ROOT, check=check, capture_output=True, timeout=30
        )

    def add_agent(self, name, *permissions):
        done = self.cli("add-agent", "--dir", self.root, "--name", name, "--target", "pc1",
                        "--allow", *permissions)
        server = json.loads(done.stdout)["mcpServers"]["phantomlilith-pc1"]
        self.assertEqual(server["command"], sys.executable)
        self.assertEqual(server["args"][:3], ["-m", "phantomlilith.remote", "mcp"])
        return server["args"][3:]

    def serve(self):
        process = subprocess.Popen([*CLI, "serve", str(self.target)], cwd=ROOT)

        def stop():
            process.kill()
            process.wait()

        self.addCleanup(stop)
        deadline = time.monotonic() + 15
        while True:
            try:
                socket.create_connection(("127.0.0.1", self.port), 1).close()
                return stop
            except OSError:
                if time.monotonic() > deadline or process.poll() is not None:
                    raise
                time.sleep(0.05)

    def test_serve_and_persistent_revocation(self):
        first = self.add_agent("a", "exec", "files.write", "view")
        second = self.add_agent("b", "files.read")
        self.assertFalse((self.target / "ca.key").exists())
        stop = self.serve()
        a, b = Mcp(self, first), Mcp(self, second)
        self.assertNotIn("isError", a.tool("files_write", path="x.txt", data="ok"))
        self.assertNotIn("isError", a.tool("screen_windows"))
        started = a.tool("exec_start", argv=["cmd.exe", "/c", "type x.txt"])
        job = json.loads(started["content"][0]["text"])["job"]
        a.tool("exec_wait", job=job)
        self.assertEqual(a.tool("exec_output", job=job)["content"][1]["text"], "ok")
        self.assertTrue(b.tool("files_write", path="x.txt", data="no")["isError"])

        config = json.loads((self.root / "config.json").read_text(encoding="utf-8"))
        del config["agents"]["a"]
        (self.root / "config.json").write_text(json.dumps(config), encoding="utf-8")
        admin = self.root / "admin"
        self.cli("push-policy", "--host", "127.0.0.1", "--port", self.port,
                 "--ca", self.root / "ca" / "ca.pem", "--cert", admin / "cert.pem",
                 "--key", admin / "key.pem", "--config", self.root / "config.json", "--vm", "pc1")
        self.assertTrue(a.tool("files_write", path="x.txt", data="no")["isError"])

        # A restart must not bring the revoked agent back.
        stop()
        self.serve()
        self.assertTrue(Mcp(self, first).tool("files_write", path="x.txt", data="no")["isError"])
        self.assertNotIn("isError", Mcp(self, second).tool("files_list"))

    def test_invalid_setup_changes_nothing(self):
        before = (self.root / "config.json").read_text(encoding="utf-8")
        for arguments in (
            ("add-target", "--dir", self.root, "--name", "pc1", "--ip", "127.0.0.1"),
            ("add-target", "--dir", self.root, "--name", "pc2", "--ip", "0.0.0.0"),
            ("add-target", "--dir", self.root, "--name", "../x", "--ip", "127.0.0.1"),
            ("add-agent", "--dir", self.root, "--name", "a", "--target", "none", "--allow", "view"),
            ("add-agent", "--dir", self.root, "--name", "../x", "--target", "pc1", "--allow", "view"),
            ("add-agent", "--dir", self.root, "--name", "a", "--target", "pc1", "--allow", "debug"),
        ):
            with self.subTest(arguments=arguments):
                self.assertNotEqual(self.cli(*arguments, check=False).returncode, 0)
        self.assertEqual((self.root / "config.json").read_text(encoding="utf-8"), before)
        self.assertFalse((self.root / "agents").exists())


if __name__ == "__main__":
    unittest.main()
