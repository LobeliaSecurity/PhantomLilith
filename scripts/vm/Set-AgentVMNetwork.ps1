<#
.SYNOPSIS
Apply the permissions and network mode in the config to a running VM. Requires elevation.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)][string]$Name,
    [Parameter(Mandatory)][string]$Config,
    [string]$Root = 'D:\PhantomLilithVMs'
)
Import-Module (Join-Path $PSScriptRoot 'PhantomLilith.Vm.psm1') -Force
$ErrorActionPreference = 'Stop'

$policy = Get-PLPolicy $Config $Name
if (-not $PSCmdlet.ShouldProcess("PL-$Name", "Apply permissions and network mode '$($policy.network.mode)'")) { return }
Assert-PLAdmin
$owned = Get-PLVm $Root $Name
Set-PLExternalNetwork -Owned $owned -Network $policy.network -ConfigureHost
if ($owned.Vm.State -eq 'Running') {
    Send-PLPolicy -Root $Root -Owned $owned -Config $Config -Attempts 3
    if ($policy.network.mode -ne 'off') {
        $credential = Import-Clixml -LiteralPath (Join-Path $owned.Folder 'credential.xml')
        $mac = (Get-VMNetworkAdapter -VM $owned.Vm -Name 'external').MacAddress
        Invoke-Command -VMId $owned.Vm.Id -Credential $credential -ArgumentList $mac, @($policy.network.dns) -ScriptBlock {
            param($Mac, $Dns)
            $nic = Get-NetAdapter | Where-Object { $_.MacAddress.Replace('-', '') -eq $Mac }
            Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses $Dns
        }
    }
}
