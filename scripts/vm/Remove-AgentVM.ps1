<#
.SYNOPSIS
Delete a VM created by New-AgentVM.ps1, with its disk, switch, and firewall rule. Requires elevation.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$')][string]$Name,
    [string]$Root = 'D:\PhantomLilithVMs'
)
Import-Module (Join-Path $PSScriptRoot 'PhantomLilith.Vm.psm1') -Force
$ErrorActionPreference = 'Stop'

if (-not $PSCmdlet.ShouldProcess("PL-$Name", 'Delete the VM, its disk, its switch, and its firewall rule')) { return }
Assert-PLAdmin
$owned = Get-PLVm $Root $Name
if ($owned.Vm.State -ne 'Off') { Stop-VM -VM $owned.Vm -TurnOff -Force }
Remove-VM -VM $owned.Vm -Force
$switch = "PL-mgmt-$Name"
if (Get-VMSwitch -Name $switch -ErrorAction SilentlyContinue) { Remove-VMSwitch -Name $switch -Force }
Get-NetFirewallRule -Name "PhantomLilith-block-$switch" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
Remove-Item -LiteralPath $owned.Folder -Recurse -Force
Save-PLLedger $Root @(Get-PLLedger $Root | Where-Object { $_.name -ne $Name })
