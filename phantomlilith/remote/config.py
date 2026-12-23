"""Host-side policy file. Anything not explicitly allowed is denied."""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from phantomlilith.errors import PhantomLilithError

PERMISSIONS = frozenset(
    {"view", "input", "exec", "files.read", "files.write", "clipboard", "vm.reset", "debug"}
)
NETWORK_MODES = ("off", "internet", "internet_and_lan")

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}")
_SHA256 = re.compile(r"[0-9a-f]{64}")


class ConfigError(PhantomLilithError):
    """The policy file is invalid. Callers must refuse to start."""


@dataclass(frozen=True)
class ExecLimits:
    max_jobs: int = 2
    timeout_seconds: int = 300
    memory_mb: int = 1024
    output_bytes: int = 1024 * 1024


@dataclass(frozen=True)
class NetworkPolicy:
    mode: str = "off"
    dns: tuple[str, ...] = ()


@dataclass(frozen=True)
class VmPolicy:
    name: str
    network: NetworkPolicy = field(default_factory=NetworkPolicy)


@dataclass(frozen=True)
class AgentPolicy:
    name: str
    cert_sha256: str
    vm: str
    permissions: frozenset[str] = frozenset()
    exec_limits: ExecLimits = field(default_factory=ExecLimits)

    def allows(self, permission: str) -> bool:
        if permission not in PERMISSIONS:
            raise ValueError(f"unknown permission: {permission}")
        return permission in self.permissions


@dataclass(frozen=True)
class RemoteConfig:
    vms: dict[str, VmPolicy]
    agents: dict[str, AgentPolicy]

    def agent_for_certificate(self, fingerprint: str) -> AgentPolicy | None:
        wanted = normalize_fingerprint(fingerprint)
        for agent in self.agents.values():
            if agent.cert_sha256 == wanted:
                return agent
        return None

    def for_vm(self, vm: str) -> dict:
        """Return the JSON policy sent to one VM, without details of other VMs."""
        return {
            "vms": {vm: {}},
            "agents": {
                agent.name: {
                    "cert_sha256": agent.cert_sha256,
                    "vm": vm,
                    "permissions": {name: True for name in sorted(agent.permissions)},
                    "exec_limits": asdict(agent.exec_limits),
                }
                for agent in self.agents.values()
                if agent.vm == vm
            },
        }

    def warnings(self) -> list[str]:
        result = []
        for agent in self.agents.values():
            if agent.allows("input") and not agent.allows("exec"):
                result.append(
                    f"agents.{agent.name}: input can open a terminal, "
                    "so denying exec does not prevent command execution"
                )
            if agent.allows("input") and not agent.allows("view"):
                result.append(f"agents.{agent.name}: input does not work without view")
        for vm in self.vms.values():
            if vm.network.mode != "off":
                result.append(
                    f"vms.{vm.name}: network mode {vm.network.mode} allows data to leave the VM"
                )
            if vm.network.mode == "internet_and_lan":
                result.append(f"vms.{vm.name}: the VM can reach devices on the LAN")
        return result


def normalize_fingerprint(value: str) -> str:
    text = value.replace(":", "").lower()
    if not _SHA256.fullmatch(text):
        raise ConfigError("certificate fingerprint must be a SHA-256 hex digest")
    return text


def _object(value: object, path: str, allowed: set[str] | frozenset[str] | None = None) -> dict:
    if not isinstance(value, dict):
        raise ConfigError(f"{path}: expected an object")
    if allowed is not None:
        unknown = sorted(set(value) - allowed)
        if unknown:
            raise ConfigError(f"{path}: unknown key: {', '.join(unknown)}")
    return value


def _name(value: str, path: str) -> str:
    if not _NAME.fullmatch(value):
        raise ConfigError(f"{path}: invalid name: {value!r}")
    return value


def _parse_network(value: object, path: str) -> NetworkPolicy:
    raw = _object(value, path, {"mode", "dns"})
    mode = raw.get("mode", "off")
    if not isinstance(mode, str) or mode not in NETWORK_MODES:
        raise ConfigError(f"{path}.mode: expected one of {', '.join(NETWORK_MODES)}")
    dns = raw.get("dns", [])
    if not isinstance(dns, list):
        raise ConfigError(f"{path}.dns: expected a list")
    for item in dns:
        try:
            if not isinstance(item, str):
                raise ValueError
            address = ipaddress.IPv4Address(item)
        except ValueError:
            raise ConfigError(f"{path}.dns: expected IPv4 address strings") from None
        if mode == "internet" and not address.is_global:
            raise ConfigError(f"{path}.dns: {item} is not reachable in internet mode")
    if mode != "off" and not dns:
        raise ConfigError(f"{path}.dns: required when the network is enabled")
    return NetworkPolicy(mode, tuple(dns))


def _parse_limits(value: object, path: str) -> ExecLimits:
    ceilings = {
        "max_jobs": 32,
        "timeout_seconds": 86400,
        "memory_mb": 65536,
        "output_bytes": 64 * 1024 * 1024,
    }
    raw = _object(value, path, set(ceilings))
    for key, item in raw.items():
        # bool is a subclass of int, so compare the exact type.
        if type(item) is not int or not 1 <= item <= ceilings[key]:
            raise ConfigError(f"{path}.{key}: expected an integer from 1 to {ceilings[key]}")
    return ExecLimits(**raw)


def _parse_agent(name: str, value: object, vms: dict[str, VmPolicy]) -> AgentPolicy:
    path = f"agents.{name}"
    raw = _object(value, path, {"cert_sha256", "vm", "permissions", "exec_limits"})
    fingerprint = raw.get("cert_sha256")
    if not isinstance(fingerprint, str):
        raise ConfigError(f"{path}.cert_sha256: required")
    vm = raw.get("vm")
    if not isinstance(vm, str) or vm not in vms:
        raise ConfigError(f"{path}.vm: must name an entry in vms")
    permissions = _object(raw.get("permissions", {}), f"{path}.permissions", PERMISSIONS)
    for key, allowed in permissions.items():
        if type(allowed) is not bool:
            raise ConfigError(f"{path}.permissions.{key}: expected true or false")
    if permissions.get("debug"):
        raise ConfigError(f"{path}.permissions.debug: not supported in this version")
    try:
        normalized = normalize_fingerprint(fingerprint)
    except ConfigError as exc:
        raise ConfigError(f"{path}.cert_sha256: {exc}") from None
    return AgentPolicy(
        name=name,
        cert_sha256=normalized,
        vm=vm,
        permissions=frozenset(key for key, allowed in permissions.items() if allowed),
        exec_limits=_parse_limits(raw.get("exec_limits", {}), f"{path}.exec_limits"),
    )


def parse_config(value: object) -> RemoteConfig:
    raw = _object(value, "config", {"vms", "agents"})
    vms: dict[str, VmPolicy] = {}
    seen_names: set[str] = set()
    for name, item in _object(raw.get("vms", {}), "vms").items():
        _name(name, "vms")
        # Hyper-V names and Windows paths are case-insensitive.
        if name.lower() in seen_names:
            raise ConfigError(f"vms.{name}: name differs only by case")
        seen_names.add(name.lower())
        entry = _object(item, f"vms.{name}", {"network"})
        vms[name] = VmPolicy(name, _parse_network(entry.get("network", {}), f"vms.{name}.network"))
    agents: dict[str, AgentPolicy] = {}
    fingerprints: set[str] = set()
    for name, item in _object(raw.get("agents", {}), "agents").items():
        _name(name, "agents")
        agent = _parse_agent(name, item, vms)
        if agent.cert_sha256 in fingerprints:
            raise ConfigError(f"agents.{name}.cert_sha256: already used by another agent")
        fingerprints.add(agent.cert_sha256)
        agents[name] = agent
    return RemoteConfig(vms, agents)


def _unique_object(pairs: list[tuple[str, object]]) -> dict:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ConfigError(f"duplicate key: {key}")
        result[key] = value
    return result


def load_config(path: str | Path) -> RemoteConfig:
    try:
        text = Path(path).read_text(encoding="utf-8-sig")
        value = json.loads(text, object_pairs_hook=_unique_object)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ConfigError(f"cannot read config: {exc}") from exc
    return parse_config(value)
