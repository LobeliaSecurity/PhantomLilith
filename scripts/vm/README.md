# Optional: disposable Hyper-V VMs

These scripts are one way to provide a target machine. They are not needed if you already have one; see [docs/remote.md](../../docs/remote.md). They run the broker and the two workers under three separate accounts, block traffic between the VMs and the host, and can recreate a VM.

## Setup

You need Windows Pro with Hyper-V, Python with `pip install "phantomlilith[remote-host]"` or `cryptography`, a Windows ISO with a valid license or evaluation edition, and the Python "Windows embeddable package (64-bit)". Run from the repository root. Scripts other than `Reset-AgentVM.ps1` need an elevated PowerShell. Add `-WhatIf` to preview.

```powershell
.\scripts\vm\New-BaseImage.ps1 -Iso C:\path\windows.iso -PythonZip C:\path\python-embed-amd64.zip -ImageIndex 1
.\scripts\vm\New-AgentVM.ps1 -Name lab1 -Config C:\path\remote-config.json
```

If you already have a Windows 11 VM, you can use a copy of it instead of an ISO. Shut it down first, and run this in place of `New-BaseImage.ps1`. It asks for a local administrator of that VM; a PIN or an empty password does not work. The original VM is not modified. In the copy, the original accounts and profiles are deleted, but installed programs and files outside the profiles remain, so do not use a VM that holds secrets.

```powershell
.\scripts\vm\New-BaseImageFromVM.ps1 -SourceVM 'Windows 11' -PythonZip C:\path\python-embed-amd64.zip
```

List image indexes with `Get-WindowsImage -ImagePath <drive>:\sources\install.wim`. The first VM also creates the CA. Then issue a certificate per agent, put its `sha256` in the config, and apply it:

```powershell
$root = 'D:\PhantomLilithVMs'
python -m phantomlilith.remote issue-client --ca-dir $root\ca --out $root\agents\agent-a --name agent-a
.\scripts\vm\Set-AgentVMNetwork.ps1 -Name lab1 -Config C:\path\remote-config.json
```

Run this MCP command for the agent. The last two options are only needed for `vm.reset`:

```text
python -m phantomlilith.remote mcp --host 10.213.1.2 --port 47800
  --ca D:\PhantomLilithVMs\ca\ca.pem
  --cert D:\PhantomLilithVMs\agents\agent-a\cert.pem
  --key D:\PhantomLilithVMs\agents\agent-a\key.pem
  --config C:\path\remote-config.json
  --reset-script C:\path\PhantomLilith\scripts\vm\Reset-AgentVM.ps1
```


## Network modes

| Network mode | Reaches |
|---|---|
| `off` (default) | Nothing outside the VM |
| `internet` | Public IPv4 addresses only; needs public resolvers in `dns` |
| `internet_and_lan` | The internet and the LAN, but not the host or other VMs |

For example: `"network": { "mode": "internet", "dns": ["1.1.1.1"] }`.


## Operation

- **Change permissions or network:** edit the config and run `Set-AgentVMNetwork.ps1`. To change permissions only, use `push-policy`. A pushed policy is lost when the VM restarts; push it again.
- **Reset or delete:** `Reset-AgentVM.ps1` and `Remove-AgentVM.ps1`. Only VMs in the ledger with a matching VM ID are touched. A reset issues a new server certificate and deletes the audit log inside the VM.
- Use a basic session in VMConnect. Closing an enhanced session can stop capture and input.
- If the host's own IP address changes, run `Set-AgentVMNetwork.ps1` again when a VM has network access.
- An expired evaluation copy of Windows shuts down about an hour after each start. Use a licensed or current image.
- Creating or resetting a VM took about 16 minutes on the test PC, including one automatic restart when Windows stalled.

## Checklist for a real VM

- [x] The base image boots and `New-AgentVM.ps1` finishes
- [x] Capture, keyboard, click, drag, and clipboard work with no VMConnect window open
- [x] Key presses, mouse moves, and clicks sent through the Hyper-V keyboard and mouse stop agent input
- [ ] Capture and input also work while a basic VMConnect session is open
- [x] A new connection from the VM to `10.213.N.1` fails, including ping
- [x] In `off` mode, no public, LAN, or host address is reachable
- [x] In `internet` mode, public addresses work; the LAN, host, other VMs, and IPv6 do not
- [x] In `internet_and_lan` mode, the LAN also works; the host and other VMs do not
- [x] `Reset-AgentVM.ps1` works without elevation and removes a test file
- [x] With two VMs, revoking or resetting one does not affect the other
- [x] `Reset-AgentVM.ps1` restores the network mode of a VM with internet access
- [ ] `Remove-AgentVM.ps1` works
- [ ] Existing WSL, Docker, and VM networking still works
