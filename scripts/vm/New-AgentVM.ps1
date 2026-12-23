<#
.SYNOPSIS
Create one disposable VM that is defined in the config. Requires elevation.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)][string]$Name,
    [Parameter(Mandatory)][string]$Config,
    [string]$Root = 'D:\PhantomLilithVMs',
    [ValidateRange(1, 64)][int]$Processors = 4,
    [ValidateRange(2, 128)][int]$MemoryGB = 6
)
Import-Module (Join-Path $PSScriptRoot 'PhantomLilith.Vm.psm1') -Force
$ErrorActionPreference = 'Stop'

$policy = Get-PLPolicy $Config $Name
$vmName = "PL-$Name"
$what = "Create VM ($Processors CPUs, $MemoryGB GB), a private switch, a firewall block rule; network: $($policy.network.mode)"
if (-not $PSCmdlet.ShouldProcess($vmName, $what)) { return }
Assert-PLAdmin
if (-not (Test-Path -LiteralPath (Join-Path $Root 'base\base.vhdx'))) { throw 'Run New-BaseImage.ps1 first.' }
if (Get-VM -Name $vmName -ErrorAction SilentlyContinue) { throw "VM $vmName already exists." }
$ledger = @(Get-PLLedger $Root)
if ($ledger | Where-Object { $_.name -eq $Name }) { throw "VM '$Name' is already in the ledger." }
$index = 1..250 | Where-Object { $_ -notin @($ledger | ForEach-Object { $_.index }) } | Select-Object -First 1

if (-not (Test-Path -LiteralPath (Join-Path $Root 'ca\ca.pem'))) {
    Invoke-PLCli @('ca-init', '--directory', (Join-Path $Root 'ca')) | Out-Null
}
if (-not (Test-Path -LiteralPath (Join-Path $Root 'admin.json'))) {
    Invoke-PLCli @('issue-client', '--ca-dir', (Join-Path $Root 'ca'), '--out', (Join-Path $Root 'admin'),
        '--name', 'admin') | Set-Content -LiteralPath (Join-Path $Root 'admin.json') -Encoding Ascii
}

$folder = Join-Path $Root "vms\$Name"
if (Test-Path -LiteralPath $folder) { throw "$folder already exists." }
New-Item -ItemType Directory -Path $folder -Force | Out-Null
$vm = New-VM -Name $vmName -Generation 2 -MemoryStartupBytes ($MemoryGB * 1GB) -NoVHD -Path $folder
# Record ownership immediately so Remove-AgentVM.ps1 can clean up a failed run.
$entry = [pscustomobject]@{ name = $Name; vmId = $vm.Id.ToString(); index = $index; switch = "PL-mgmt-$Name" }
Save-PLLedger $Root ($ledger + $entry)

Set-VM -VM $vm -ProcessorCount $Processors -StaticMemory -AutomaticCheckpointsEnabled $false `
    -CheckpointType Disabled -AutomaticStartAction Nothing -AutomaticStopAction TurnOff
Set-VMFirmware -VM $vm -EnableSecureBoot On -SecureBootTemplate MicrosoftWindows
Set-VMKeyProtector -VM $vm -NewLocalKeyProtector
Enable-VMTPM -VM $vm
Set-VMVideo -VM $vm -ResolutionType Single -HorizontalResolution 1920 -VerticalResolution 1080
Get-VMNetworkAdapter -VM $vm | Remove-VMNetworkAdapter
Add-VMNetworkAdapter -VM $vm -Name 'management'
Add-VMNetworkAdapter -VM $vm -Name 'external'
New-PLManagementSwitch $Name $index | Out-Null
Set-PLManagementAcl (Get-VMNetworkAdapter -VM $vm -Name 'management') (Get-PLAddress $index).ManagementHost

Initialize-PLGuest -Root $Root -Owned (Get-PLVm $Root $Name) -Policy $policy -Config $Config -ConfigureHost
Write-Host "$vmName is ready at $((Get-PLAddress $index).ManagementGuest):47800"
