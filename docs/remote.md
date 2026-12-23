# Remote control for AI agents

Local AI agents on one PC (the host) operate other Windows machines (the targets) through MCP: screen capture, mouse and keyboard, background commands, and file transfer.

This starts from a target machine that already has Python 3.10+ and PhantomLilith installed. How you provide and isolate that machine is up to you. A VM or a spare PC without important data is best: PhantomLilith does not isolate it, and does not limit its network access.

## Setup

**1. Install.** The target needs only the package. The host also needs `cryptography`:

```powershell
pip install git+https://github.com/LobeliaSecurity/PhantomLilith.git   # target
pip install cryptography                                               # host, in addition
```

**2. On the host, register the target and an agent.** `--ip` is the target's own address, as seen from the host.

```powershell
python -m phantomlilith.remote add-target --dir C:\pl --name pc1 --ip 192.168.1.20
python -m phantomlilith.remote add-agent --dir C:\pl --name agent-a --target pc1 --allow view input exec
```

`add-agent` prints the MCP settings. Add them to the agent's MCP config, for example `.cursor/mcp.json`.

**3. Copy `C:\pl\targets\pc1` to the target**, into the user's profile. It contains the target's private key, so do not leave copies elsewhere. Never copy `ca` or `admin`.

**4. On the target, allow the port once** in an elevated PowerShell, using the host's address:

```powershell
New-NetFirewallRule -DisplayName 'PhantomLilith' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 47800 -RemoteAddress 192.168.1.10
```

**5. On the target, start it** in a normal, signed-in PowerShell. Keep the window open:

```powershell
python -m phantomlilith.remote serve $HOME\pc1
```

Capture and input need a signed-in, unlocked desktop. They stop while the screen is locked or a Remote Desktop window is disconnected.

## Permissions

Nothing is allowed unless listed.

| Permission | Allows |
|---|---|
| `view` | Screen capture and window list |
| `input` | Mouse and keyboard, one agent at a time |
| `exec` | Background commands |
| `files.read`, `files.write` | The agent's own work folder |
| `clipboard` | Reading and replacing clipboard text |

`vm.reset` is only for the optional VM scripts, and `debug` is reserved. Limits on commands can be set per agent in `config.json`; these are the defaults:

```json
"exec_limits": { "max_jobs": 2, "timeout_seconds": 300, "memory_mb": 1024, "output_bytes": 1048576 }
```

Unknown keys and invalid values are errors. Check the file with `check-config --config C:\pl\config.json`.

## Operation

- **Change or revoke permissions:** edit `C:\pl\config.json` and send it. An agent whose policy changed is disconnected and its commands are killed. `serve` saves the policy, so it also applies after a restart.

  ```powershell
  python -m phantomlilith.remote push-policy --host 192.168.1.20 --port 47800 --ca C:\pl\ca\ca.pem --cert C:\pl\admin\cert.pem --key C:\pl\admin\key.pem --config C:\pl\config.json --vm pc1
  ```

- **Add an agent later:** run `add-agent`, then `push-policy`.
- **Take over by hand:** touching the mouse or keyboard on the target stops agent input. It resumes after 10 seconds without input, and agents must capture the screen again.
- **Audit:** the target writes `audit.jsonl` in its folder. To collect it on the host, run `audit` with the same connection options and `--output <file>`. It records who did what and whether it was allowed, never typed text, images, commands, or output.
- **Certificates** last 30 days, the CA one year. To renew a target, delete `targets\pc1` and run `add-target` again, then copy the folder. To renew an agent, delete `agents\agent-a` and run `add-agent` again, then `push-policy`.

## How it works

Each agent runs its own MCP server process on the host, which connects over TLS 1.3 to the broker on the target. The broker checks the CA, the registered certificate fingerprint, and the permission for every call. Connections always go from the host to the target.

## Limits

- **The target machine is the security boundary.** With `serve`, commands run as the signed-in user, so an agent with `exec` or `input` can read that user's files, including the target's key and policy, and can stop or change the broker. Permissions are a guard against mistakes for such agents, not a sandbox. Use a normal account without administrator rights.
- `input` can open a terminal, so denying `exec` alone does not prevent commands.
- Agents on the same target are not isolated from each other. Use one target per agent for that.
- To separate the parts, run `broker`, `desktop-worker`, and `exec-worker` under different accounts instead of `serve`. The [optional VM scripts](../scripts/vm/README.md) do this.
- Windows that run as administrator do not accept input from a normal `serve`.
- Job Objects contain normal child processes. A command that asks another service to start a process, such as WMI, can leave the job.
- An agent that can run programs on the host as you can read the certificates there and bypass everything here.
- Text on the screen can contain prompt injection. Permissions limit the damage; they do not prevent it.
- Some apps drop fast typing. Windows 11 Notepad loses characters after a space; pasting, or typing one character per call, worked.
- Do not use this for live malware.
