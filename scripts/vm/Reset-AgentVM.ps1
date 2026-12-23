<#
.SYNOPSIS
Discard a VM's disk and recreate it from the base image.
Works for members of Hyper-V Administrators without elevation.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)][string]$Name,
    [Parameter(Mandatory)][string]$Config,
    [string]$Root = 'D:\PhantomLilithVMs',
    # Skip the confirmation. "powershell -File" cannot pass -Confirm:$false.
    [switch]$Force
)
if ($Force) { $ConfirmPreference = 'None' }
Import-Module (Join-Path $PSScriptRoot 'PhantomLilith.Vm.psm1') -Force
$ErrorActionPreference = 'Stop'

$policy = Get-PLPolicy $Config $Name
if (-not $PSCmdlet.ShouldProcess("PL-$Name", 'Delete the VM disk and everything on it, then recreate it')) { return }
Initialize-PLGuest -Root $Root -Owned (Get-PLVm $Root $Name) -Policy $policy -Config $Config
