import tempfile
import unittest
from pathlib import Path

from phantomlilith.remote.config import PERMISSIONS, ConfigError, load_config, parse_config


def make_config(*, permissions=None, network=None, **agent):
    entry = {"cert_sha256": "ab" * 32, "vm": "lab1", **agent}
    if permissions is not None:
        entry["permissions"] = permissions
    vm = {} if network is None else {"network": network}
    return {"vms": {"lab1": vm}, "agents": {"agent-a": entry}}


class RemoteConfigTests(unittest.TestCase):
    def test_everything_is_denied_by_default(self):
        config = parse_config(make_config())
        self.assertEqual(config.vms["lab1"].network.mode, "off")
        for permission in PERMISSIONS:
            self.assertFalse(config.agents["agent-a"].allows(permission))

    def test_only_explicit_permissions_are_granted(self):
        agent = parse_config(make_config(permissions={"view": True, "exec": False})).agents["agent-a"]
        self.assertEqual(agent.permissions, {"view"})

    def test_invalid_values_are_rejected(self):
        cases = {
            "unknown permission": make_config(permissions={"veiw": True}),
            "truthy permission": make_config(permissions={"exec": 1}),
            "debug": make_config(permissions={"debug": True}),
            "unknown vm": make_config(vm="other"),
            "bad fingerprint": make_config(cert_sha256="abc"),
            "boolean limit": make_config(exec_limits={"max_jobs": True}),
            "zero limit": make_config(exec_limits={"max_jobs": 0}),
            "unknown network": make_config(network={"mode": "on"}),
            "missing dns": make_config(network={"mode": "internet"}),
            "private dns": make_config(network={"mode": "internet", "dns": ["192.168.1.1"]}),
            "unknown root": {"agent": {}},
        }
        for name, value in cases.items():
            with self.subTest(name), self.assertRaises(ConfigError):
                parse_config(value)

    def test_shared_certificate_is_rejected(self):
        value = make_config()
        value["agents"]["agent-b"] = dict(value["agents"]["agent-a"], cert_sha256="AB" * 32)
        with self.assertRaises(ConfigError):
            parse_config(value)

    def test_certificate_lookup(self):
        config = parse_config(make_config())
        self.assertEqual(config.agent_for_certificate(":".join(["AB"] * 32)).name, "agent-a")
        self.assertIsNone(config.agent_for_certificate("cd" * 32))

    def test_risky_settings_warn(self):
        config = parse_config(
            make_config(
                permissions={"view": True, "input": True},
                network={"mode": "internet_and_lan", "dns": ["192.168.1.1"]},
            )
        )
        self.assertEqual(len(config.warnings()), 3)
        self.assertEqual(parse_config(make_config()).warnings(), [])

    def test_duplicate_json_keys_are_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            path.write_text('{"vms": {}, "vms": {}}', encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(path)


if __name__ == "__main__":
    unittest.main()
