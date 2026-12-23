"""Command line: ``python -m phantomlilith.remote <command>``."""

from __future__ import annotations

import argparse
import asyncio
import ctypes
import hashlib
import json
import os
import ssl
import sys
from pathlib import Path

from phantomlilith.errors import PhantomLilithError
from phantomlilith.remote.client import RemoteClient
from phantomlilith.remote.config import RemoteConfig, load_config
from phantomlilith.remote.protocol import RemoteError
from phantomlilith.remote.tls import client_context, server_context


def _token(path: str) -> bytes:
    return Path(path).read_bytes()


def _load(path: str) -> RemoteConfig:
    config = load_config(path)
    for warning in config.warnings():
        print(f"warning: {warning}", file=sys.stderr)
    return config


async def _connect(args) -> RemoteClient:
    context = client_context(args.ca, args.cert, args.key)
    return await RemoteClient.connect(args.host, args.port, context)


def _ca_init(args) -> None:
    from phantomlilith.remote import ca

    print(ca.create_ca(args.directory))


def _issue(args) -> None:
    from phantomlilith.remote import ca

    if args.command == "issue-server":
        issued = ca.issue_server(args.ca_dir, args.out, args.name, args.ip)
    else:
        issued = ca.issue_client(args.ca_dir, args.out, args.name)
    print(
        json.dumps({"cert": str(issued.cert), "key": str(issued.key), "sha256": issued.sha256})
    )


def _check_config(args) -> None:
    config = _load(args.config)
    if args.vm is None:
        print(json.dumps({"vms": sorted(config.vms), "agents": sorted(config.agents)}))
        return
    if args.vm not in config.vms:
        raise RemoteError("not_found", "the VM is not in the config")
    network = config.vms[args.vm].network
    print(
        json.dumps(
            {
                "name": args.vm,
                "network": {"mode": network.mode, "dns": list(network.dns)},
                "policy": config.for_vm(args.vm),
            }
        )
    )


async def _broker(args) -> None:
    from phantomlilith.remote.broker import AuditLog, Broker
    from phantomlilith.remote.worker import WorkerLink

    desktop = WorkerLink(args.desktop_port, _token(args.desktop_token))
    execution = WorkerLink(args.exec_port, _token(args.exec_token))
    broker = Broker(
        load_config(args.config),
        args.vm,
        args.admin_sha256,
        server_context(args.ca, args.cert, args.key),
        backends={
            "screen": desktop,
            "input": desktop,
            "clipboard": desktop,
            "exec": execution,
            "files": execution,
        },
        audit=AuditLog(args.audit),
    )
    await broker.start(args.host, args.port)
    try:
        await asyncio.Event().wait()
    finally:
        await broker.stop()
        await desktop.close()
        await execution.close()


async def _worker(args) -> None:
    from phantomlilith.remote.worker import WorkerServer

    desktop = None
    if args.command == "desktop-worker":
        from phantomlilith.remote.desktop_worker import DesktopBackend

        backend = desktop = DesktopBackend()
        desktop.start()
    else:
        from phantomlilith.remote.exec_worker import ExecBackend
        from phantomlilith.remote.files import CombinedBackend, FilesBackend

        backend = CombinedBackend({"exec": ExecBackend(args.root), "files": FilesBackend(args.root)})
    server = WorkerServer(backend, _token(args.token))
    try:
        await server.start(args.port)
        await asyncio.Event().wait()
    finally:
        await server.stop()
        if desktop is not None:
            desktop.stop()


async def _serve(args) -> None:
    """Run the broker and both workers in one process, as the signed-in user."""
    from phantomlilith.remote.broker import AuditLog, Broker
    from phantomlilith.remote.desktop_worker import DesktopBackend
    from phantomlilith.remote.exec_worker import ExecBackend
    from phantomlilith.remote.files import FilesBackend

    folder = Path(args.folder).resolve()
    target = json.loads((folder / "target.json").read_text(encoding="utf-8-sig"))
    if ctypes.windll.shell32.IsUserAnAdmin():
        print("warning: agents get administrator rights; use a normal window", file=sys.stderr)

    def save(config: RemoteConfig) -> None:
        path = folder / "policy.json"
        temporary = path.with_name("policy.json.tmp")
        temporary.write_text(json.dumps(config.for_vm(target["name"])), encoding="utf-8")
        os.replace(temporary, path)

    work = folder / "work"
    desktop, execution, files = DesktopBackend(), ExecBackend(work), FilesBackend(work)
    broker = Broker(
        load_config(folder / "policy.json"),
        target["name"],
        target["admin_sha256"],
        server_context(folder / "ca.pem", folder / "cert.pem", folder / "key.pem"),
        backends={
            "screen": desktop,
            "input": desktop,
            "clipboard": desktop,
            "exec": execution,
            "files": files,
        },
        audit=AuditLog(folder / "audit.jsonl"),
        save_policy=save,
    )
    desktop.start()
    try:
        await broker.start(target["host"], target["port"])
        print(f"listening on {target['host']}:{target['port']}; press Ctrl+C to stop", flush=True)
        await asyncio.Event().wait()
    finally:
        await broker.stop()
        desktop.stop()


def _add_target(args) -> None:
    from phantomlilith.remote import enroll

    folder = enroll.add_target(Path(args.dir), args.name, args.ip, args.port)
    print(f"Created {folder}")
    print("After add-agent, copy this folder to the target machine and run there:")
    print("  python -m phantomlilith.remote serve <folder>")


def _add_agent(args) -> None:
    from phantomlilith.remote import enroll

    settings = enroll.add_agent(Path(args.dir), args.name, args.target, args.allow)
    _load(str(Path(args.dir) / "config.json"))
    print(json.dumps(settings, indent=2))


async def _push_policy(args) -> None:
    config = _load(args.config)
    if args.vm not in config.vms:
        raise RemoteError("not_found", "the VM is not in the config")
    async with await _connect(args) as client:
        await client.call("policy.update", {"config": config.for_vm(args.vm)})


async def _audit(args) -> None:
    """Append new entries to a host file. Survives VM resets and reconnects."""
    path = Path(args.output)
    boot, after = "", 0
    if path.exists():
        with open(path, encoding="utf-8") as file:
            for line in file:
                try:
                    entry = json.loads(line)
                    boot, after = entry["boot"], entry["seq"]
                except (ValueError, KeyError, TypeError):
                    continue
    while True:
        try:
            async with await _connect(args) as client:
                while True:
                    result, _ = await client.call("audit.read", {"after": after})
                    if result["boot"] != boot:
                        # A new broker numbers its entries from the start.
                        boot, after = result["boot"], 0
                        result, _ = await client.call("audit.read", {"after": 0})
                    with open(path, "a", encoding="utf-8") as file:
                        if result["lost"] and result["entries"]:
                            lost = {"boot": boot, "seq": after, "lost": result["lost"]}
                            file.write(json.dumps(lost) + "\n")
                        for entry in result["entries"]:
                            file.write(json.dumps(entry, ensure_ascii=False) + "\n")
                            after = entry["seq"]
                    if args.once and after >= result["last"]:
                        return
                    if after >= result["last"]:
                        await asyncio.sleep(args.interval)
        except (OSError, ssl.SSLError, asyncio.TimeoutError) as exc:
            if args.once:
                raise
            print(f"audit: {exc}; retrying", file=sys.stderr)
            await asyncio.sleep(args.interval)


async def _mcp(args) -> None:
    from phantomlilith.remote.mcp import McpServer, serve_stdio

    fingerprint = hashlib.sha256(
        ssl.PEM_cert_to_DER_cert(Path(args.cert).read_text(encoding="ascii"))
    ).hexdigest()

    async def reset() -> None:
        # Read the policy each time so revocation takes effect immediately.
        agent = load_config(args.config).agent_for_certificate(fingerprint)
        if agent is None or not agent.allows("vm.reset"):
            raise RemoteError("denied", "the operation is not permitted")
        shell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        process = await asyncio.create_subprocess_exec(
            str(shell),
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            args.reset_script,
            "-Name",
            agent.vm,
            "-Config",
            args.config,
            "-Force",
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=sys.stderr,
        )
        if await process.wait():
            raise RemoteError("reset_failed", "the VM could not be reset")

    enabled = args.config is not None and args.reset_script is not None
    await serve_stdio(McpServer(lambda: _connect(args), reset if enabled else None))


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m phantomlilith.remote")
    commands = parser.add_subparsers(dest="command", required=True)

    def add(name: str, function, *options: str) -> argparse.ArgumentParser:
        command = commands.add_parser(name)
        command.set_defaults(function=function)
        for option in options:
            is_port = option.endswith("port")
            command.add_argument(f"--{option}", required=True, type=int if is_port else str)
        return command

    add_target = add("add-target", _add_target, "dir", "name", "ip")
    add_target.add_argument("--port", type=int, default=47800)
    add_agent = add("add-agent", _add_agent, "dir", "name", "target")
    add_agent.add_argument(
        "--allow",
        nargs="+",
        required=True,
        choices=("view", "input", "exec", "files.read", "files.write", "clipboard"),
    )
    add("serve", _serve).add_argument("folder")
    remote = ("host", "port", "ca", "cert", "key")
    add("ca-init", _ca_init, "directory")
    add("issue-server", _issue, "ca-dir", "out", "name", "ip")
    add("issue-client", _issue, "ca-dir", "out", "name")
    add("check-config", _check_config, "config").add_argument("--vm")
    add(
        "broker",
        _broker,
        *remote,
        "config",
        "vm",
        "admin-sha256",
        "desktop-port",
        "desktop-token",
        "exec-port",
        "exec-token",
        "audit",
    )
    add("desktop-worker", _worker, "port", "token")
    add("exec-worker", _worker, "port", "token", "root")
    add("push-policy", _push_policy, *remote, "config", "vm")
    audit = add("audit", _audit, *remote, "output")
    audit.add_argument("--interval", type=float, default=2.0)
    audit.add_argument("--once", action="store_true")
    mcp = add("mcp", _mcp, *remote)
    mcp.add_argument("--config")
    mcp.add_argument("--reset-script")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        result = args.function(args)
        if asyncio.iscoroutine(result):
            asyncio.run(result)
    except KeyboardInterrupt:
        return 130
    except (PhantomLilithError, OSError, ValueError, asyncio.TimeoutError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
