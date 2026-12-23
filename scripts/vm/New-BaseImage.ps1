<#
.SYNOPSIS
Create the read-only base disk from a Windows ISO. Requires elevation.
.PARAMETER PythonZip
The official "Windows embeddable package (64-bit)" of Python 3.10 or later.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)][string]$Iso,
    [Parameter(Mandatory)][string]$PythonZip,
    [int]$ImageIndex = 1,
    [string]$Root = 'D:\PhantomLilithVMs',
    [ValidateRange(40, 1024)][int]$SizeGB = 80
)
Import-Module (Join-Path $PSScriptRoot 'PhantomLilith.Vm.psm1') -Force
$ErrorActionPreference = 'Stop'

$isoPath = (Resolve-Path -LiteralPath $Iso).Path
$zipPath = (Resolve-Path -LiteralPath $PythonZip).Path
$base = Join-Path $Root 'base'
$disk = Join-Path $base 'base.vhdx'
if (Test-Path -LiteralPath $disk) { throw "$disk already exists. VM disks depend on it, so it was not replaced." }
if (-not $PSCmdlet.ShouldProcess($disk, "Create a Windows base disk from $isoPath (image $ImageIndex)")) { return }
Assert-PLAdmin

Protect-PLRoot $Root

$temporary = Join-Path $base 'building.vhdx'
if (Test-Path -LiteralPath $temporary) { throw "$temporary is left from an earlier run. Check it and delete it." }
$mounted = $false
$image = Mount-DiskImage -ImagePath $isoPath -PassThru
try {
    $letter = ($image | Get-Volume).DriveLetter
    $source = 'install.wim', 'install.esd' | ForEach-Object { "${letter}:\sources\$_" } |
        Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $source) { throw 'The ISO does not contain a Windows image.' }
    $windowsImage = Get-WindowsImage -ImagePath $source -Index $ImageIndex
    Write-Host "Image: $($windowsImage.ImageName)"

    New-VHD -Path $temporary -SizeBytes ($SizeGB * 1GB) -Dynamic | Out-Null
    $target = Mount-VHD -Path $temporary -PassThru | Get-Disk
    $mounted = $true
    Initialize-Disk -InputObject $target -PartitionStyle GPT
    $efi = New-Partition -DiskNumber $target.Number -Size 260MB -GptType '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' -AssignDriveLetter
    Format-Volume -Partition $efi -FileSystem FAT32 -Confirm:$false | Out-Null
    $main = New-Partition -DiskNumber $target.Number -UseMaximumSize -AssignDriveLetter
    Format-Volume -Partition $main -FileSystem NTFS -Confirm:$false | Out-Null
    $windows = "$($main.DriveLetter):"

    Expand-WindowsImage -ImagePath $source -Index $ImageIndex -ApplyPath "$windows\" | Out-Null
    & "$windows\Windows\System32\bcdboot.exe" "$windows\Windows" /s "$($efi.DriveLetter):" /f UEFI | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'bcdboot failed.' }

    New-PLPayload $zipPath "$windows\PhantomLilith"

    # Shared by new disks only until Guest-Setup.ps1 replaces it, before any NIC is connected.
    $password = New-PLPassword
    $culture = (Get-Culture).Name
    $component = 'processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"'
    $unattend = @"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" $component>
      <ComputerName>*</ComputerName>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" $component>
      <InputLocale>$culture</InputLocale>
      <SystemLocale>$culture</SystemLocale>
      <UILanguage>$($windowsImage.Languages[0])</UILanguage>
      <UserLocale>$culture</UserLocale>
    </component>
    <component name="Microsoft-Windows-Shell-Setup" $component>
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <ProtectYourPC>3</ProtectYourPC>
      </OOBE>
      <UserAccounts>
        <LocalAccounts>
          <LocalAccount wcm:action="add" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
            <Name>PLAdmin</Name>
            <Group>Administrators</Group>
            <Password><Value>$password</Value><PlainText>true</PlainText></Password>
          </LocalAccount>
        </LocalAccounts>
      </UserAccounts>
    </component>
  </settings>
</unattend>
"@
    New-Item -ItemType Directory -Path "$windows\Windows\Panther" -Force | Out-Null
    [IO.File]::WriteAllText("$windows\Windows\Panther\unattend.xml", $unattend, (New-Object Text.UTF8Encoding($false)))
    New-PLCredential $password | Export-Clixml -LiteralPath (Join-Path $base 'credential.xml')

    Dismount-VHD -Path $temporary
    $mounted = $false
    Move-Item -LiteralPath $temporary -Destination $disk
    Set-ItemProperty -LiteralPath $disk -Name IsReadOnly -Value $true
} finally {
    if ($mounted) { Dismount-VHD -Path $temporary }
    Dismount-DiskImage -ImagePath $isoPath | Out-Null
}
Write-Host "Created $disk"
