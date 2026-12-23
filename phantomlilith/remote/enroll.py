"""Host-side setup: one folder per target machine, one certificate per agent.

Layout: ``ca/`` and ``admin/`` stay on the host, ``agents/<name>/`` belongs to the
agent, and ``targets/<name>/`` is copied to the target machine.
"""

from __future__ import annotations

import ipaddress
import json
import os
import sys
from pathlib import Path

from phantomlilith.remote import ca
from phantomlilith.remote.config import ConfigError, RemoteConfig, load_config, parse_config

DEFAULT_PORT = 47800


def write_json(path: Path, value: object) -> None:
    """Replace the file in one step, so an interrupted write cannot corrupt it."""
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    os.replace(temporary, path)


def _read_config(root: Path) -> dict:
    path = root / "config.json"
    if not path.exists():
        return {"vms": {}, "agents": {}}
    load_config(path)
    value = json.loads(path.read_text(encoding="utf-8-sig"))
    return {"vms": value.get("vms", {}), "agents": value.get("agents", {})}


def _write_policy(root: Path, config: RemoteConfig, target: str) -> None:
    write_json(root / "targets" / target / "policy.json", config.for_vm(target))


def add_target(root: Path, name: str, ip: str, port: int = DEFAULT_PORT) -> Path:
    """Create the folder to copy to a machine. Delete that folder first to renew it."""
    address = ipaddress.ip_address(ip)
    if address.is_unspecified:
        raise ConfigError("give the address the host connects to, not 0.0.0.0")
    if not 1 <= port <= 65535:
        raise ConfigError("the port must be from 1 to 65535")
    value = _read_config(root)
    value["vms"].setdefault(name, {})
    config = parse_config(value)
    folder = root / "targets" / name
    if folder.exists():
        raise ConfigError(f"{folder} already exists")
    if not (root / "ca" / "ca.pem").exists():
        ca.create_ca(root / "ca")
    if not (root / "admin.json").exists():
        admin = ca.issue_client(root / "ca", root / "admin", "admin")
        write_json(root / "admin.json", {"sha256": admin.sha256})
    ca.issue_server(root / "ca", folder, name, str(address))
    (folder / "ca.pem").write_bytes((root / "ca" / "ca.pem").read_bytes())
    admin_sha256 = json.loads((root / "admin.json").read_text(encoding="utf-8-sig"))["sha256"]
    write_json(
        folder / "target.json",
        {"name": name, "host": str(address), "port": port, "admin_sha256": admin_sha256},
    )
    _write_policy(root, config, name)
    write_json(root / "config.json", value)
    return folder


def add_agent(root: Path, name: str, target: str, permissions: list[str]) -> dict:
    """Issue a certificate, register it, and return the MCP server settings."""
    value = _read_config(root)
    if target not in value["vms"]:
        raise ConfigError(f"unknown target: {target}")
    entry = {
        "cert_sha256": "0" * 64,
        "vm": target,
        "permissions": {permission: True for permission in permissions},
    }
    # Check the name and permissions before creating any file.
    parse_config({"vms": value["vms"], "agents": {name: entry}})
    folder = root / "agents" / name
    if folder.exists():
        raise ConfigError(f"{folder} already exists")
    endpoint = json.loads((root / "targets" / target / "target.json").read_text(encoding="utf-8"))
    issued = ca.issue_client(root / "ca", folder, name)
    entry["cert_sha256"] = issued.sha256
    value["agents"][name] = entry
    config = parse_config(value)
    _write_policy(root, config, target)
    write_json(root / "config.json", value)
    arguments = ["-m", "phantomlilith.remote", "mcp"]
    for key, item in (
        ("host", endpoint["host"]),
        ("port", endpoint["port"]),
        ("ca", (root / "ca" / "ca.pem").resolve()),
        ("cert", issued.cert.resolve()),
        ("key", issued.key.resolve()),
    ):
        arguments += [f"--{key}", str(item)]
    server = {"command": sys.executable, "args": arguments}
    return {"mcpServers": {f"phantomlilith-{target}": server}}
