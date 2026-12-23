<#
.SYNOPSIS
Create the read-only base disk from a copy of an existing Windows VM. Requires elevation.
.DESCRIPTION
The source VM must be shut down and is never modified. The copy is started in a
temporary VM without a network adapter, where the original user accounts and
their profiles are deleted.
.PARAMETER Credential
A local administrator inside the source VM. A PIN or an empty password does not work.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)][string]$SourceVM,
    [Parameter(Mandatory)][string]$PythonZip,
    [Management.Automation.PSCredential]$Credential,
    [string]$Root = 'D:\PhantomLilithVMs'
)
Import-Module (Join-Path $PSScriptRoot 'PhantomLilith.Vm.psm1') -Force
$ErrorActionPreference = 'Stop'

$zipPath = (Resolve-Path -LiteralPath $PythonZip).Path
$source = @(Get-VM | Where-Object { $_.Name -eq $SourceVM })
if ($source.Count -ne 1) { throw "Expected exactly one VM named '$SourceVM'." }
$source = $source[0]
if ($source.Generation -ne 2) { throw 'The source must be a generation 2 VM.' }
$base = Join-Path $Root 'base'
$disk = Join-Path $base 'base.vhdx'
if (Test-Path -LiteralPath $disk) { throw "$disk already exists. VM disks depend on it, so it was not replaced." }
if (-not $PSCmdlet.ShouldProcess($disk, "Create a base disk from a copy of '$SourceVM'")) { return }
Assert-PLAdmin
if ($source.State -ne 'Off') { throw "Shut down '$SourceVM' from inside Windows, then run this again." }
$drives = @(Get-VMHardDiskDrive -VM $source)
if ($drives.Count -ne 1) { throw 'The source VM must have exactly one disk.' }
$temporary = Join-Path $base 'building.vhdx'
if (Test-Path -LiteralPath $temporary) { throw "$temporary is left from an earlier run. Check it and delete it." }
if (Get-VM -Name 'PL-build' -ErrorAction SilentlyContinue) { throw 'VM PL-build already exists.' }
if (-not $Credential) { $Credential = Get-Credential -Message "Local administrator inside $SourceVM" }
if (-not $Credential) { throw 'A credential is required.' }

Protect-PLRoot $Root
$staging = Join-Path $base ('payload-' + [Guid]::NewGuid().ToString('N'))
$vm = $null
$finished = $false
try {
    New-PLPayload $zipPath "$staging\files"
    Compress-Archive -Path "$staging\files\*" -DestinationPath "$staging\payload.zip"

    Write-Host 'Copying the disk. The source VM is not modified.'
    Convert-VHD -Path $drives[0].Path -DestinationPath $temporary -VHDType Dynamic
    $vm = New-VM -Name 'PL-build' -Generation 2 -MemoryStartupBytes 4GB -VHDPath $temporary -Path $staging
    Get-VMNetworkAdapter -VM $vm | Remove-VMNetworkAdapter
    Set-VM -VM $vm -ProcessorCount 4 -StaticMemory -CheckpointType Disabled `
        -AutomaticCheckpointsEnabled $false -AutomaticStartAction Nothing
    $firmware = Get-VMFirmware -VM $source
    Set-VMFirmware -VM $vm -EnableSecureBoot $firmware.SecureBoot
    Start-VM -VM $vm
    Write-Host 'Preparing the copy.'
    while ($true) {
        try { Wait-PLGuest $vm $Credential 10; break }
        catch [Security.Authentication.InvalidCredentialException] {
            Write-Warning "$($_.Exception.Message) Enter it again, or cancel to stop. The copy is kept until then."
            $Credential = Get-Credential -Message "Local administrator inside $SourceVM"
            if (-not $Credential) { throw 'Cancelled.' }
        }
    }

    $password = New-PLPassword
    $admin = New-PLCredential $password
    Invoke-Command -VMId $vm.Id -Credential $Credential -ArgumentList $password -ScriptBlock {
        param($Password)
        $ErrorActionPreference = 'Stop'
        $user = New-LocalUser -Name 'PLAdmin' -PasswordNeverExpires `
            -Password (ConvertTo-SecureString $Password -AsPlainText -Force)
        Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $user
        Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name AutoAdminLogon -Value '0'
        # VMs get a vTPM later. Do not let Windows start encrypting the disk then.
        $key = 'HKLM:\SYSTEM\CurrentControlSet\Control\BitLocker'
        if (-not (Test-Path $key)) { New-Item $key | Out-Null }
        Set-ItemProperty $key -Name PreventDeviceEncryption -Value 1 -Type DWord
    }
    # Restart so that no original user is signed in while the profiles are deleted.
    Stop-PLGuest $vm
    Start-VM -VM $vm
    Wait-PLGuest $vm $admin 10

    $session = New-PSSession -VMId $vm.Id -Credential $admin
    try {
        Copy-Item -LiteralPath "$staging\payload.zip" -Destination 'C:\Windows\Temp\payload.zip' -ToSession $session
        $accounts = @(Invoke-Command -Session $session -ScriptBlock {
            $ErrorActionPreference = 'Stop'
            if (Test-Path 'C:\PhantomLilith') { throw 'C:\PhantomLilith already exists in the source VM.' }
            Expand-Archive 'C:\Windows\Temp\payload.zip' 'C:\PhantomLilith'
            Remove-Item 'C:\Windows\Temp\payload.zip'
            $volume = Get-CimInstance -Namespace root/cimv2/Security/MicrosoftVolumeEncryption `
                -ClassName Win32_EncryptableVolume -Filter "DriveLetter='C:'" -ErrorAction SilentlyContinue
            if ($volume -and $volume.ProtectionStatus -ne 0) { throw 'Turn off BitLocker in the source VM first.' }
            # Keep Windows from signing the last user in again after a restart.
            Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' `
                -Name DisableAutomaticRestartSignOn -Value 1 -Type DWord
            foreach ($user in Get-LocalUser | Where-Object { $_.Name -ne 'PLAdmin' -and $_.Enabled }) {
                $sid = $user.SID.Value
                $userProfile = Get-CimInstance Win32_UserProfile | Where-Object { $_.SID -eq $sid }
                Disable-LocalUser -SID $sid
                [pscustomobject]@{ Sid = $sid; Path = $(if ($userProfile) { $userProfile.LocalPath }) }
            }
        })
    } finally { Remove-PSSession $session }

    # Services can hold files in a profile for a while, so wait and retry, then restart.
    for ($attempt = 1; ; $attempt++) {
        Stop-PLGuest $vm
        Start-VM -VM $vm
        Wait-PLGuest $vm $admin 10
        Write-Host "Deleting the original accounts from the copy (attempt $attempt of 3)."
        $left = @(Invoke-Command -VMId $vm.Id -Credential $admin -ArgumentList (, $accounts) -ScriptBlock {
            param($Accounts)
            $ErrorActionPreference = 'Stop'
            foreach ($account in $Accounts) {
                $sid = $account.Sid
                $deadline = (Get-Date).AddMinutes(2)
                while ($true) {
                    $problem = $null
                    try {
                        Get-CimInstance Win32_UserProfile | Where-Object { $_.SID -eq $sid } | Remove-CimInstance
                        if ($account.Path -like 'C:\Users\?*' -and (Test-Path -LiteralPath $account.Path)) {
                            # rd does not follow the junctions inside a profile.
                            $ErrorActionPreference = 'Continue'
                            & cmd.exe /c rd /s /q "$($account.Path)" 2>&1 | Out-Null
                            $ErrorActionPreference = 'Stop'
                            if (Test-Path -LiteralPath $account.Path) { throw "$($account.Path) is still in use" }
                        }
                        break
                    } catch { $problem = "$_" }
                    if ((Get-Date) -gt $deadline) { break }
                    Start-Sleep -Seconds 5
                }
                if ($problem) { $problem; continue }
                # The built-in administrator cannot be deleted; it stays disabled.
                if ($sid -notlike '*-500') { Get-LocalUser | Where-Object { $_.SID.Value -eq $sid } | Remove-LocalUser }
            }
        })
        if (-not $left.Count) { break }
        if ($attempt -ge 3) { throw "Could not delete the original profiles: $($left -join '; ')" }
    }
    Stop-PLGuest $vm
    Remove-VM -VM $vm -Force
    $vm = $null
    $admin | Export-Clixml -LiteralPath (Join-Path $base 'credential.xml')
    Move-Item -LiteralPath $temporary -Destination $disk
    Set-ItemProperty -LiteralPath $disk -Name IsReadOnly -Value $true
    $finished = $true
} finally {
    if ($vm) {
        if ((Get-VM -Id $vm.Id).State -ne 'Off') { Stop-VM -VM $vm -TurnOff -Force }
        Remove-VM -VM $vm -Force
    }
    if (Test-Path -LiteralPath $staging) { Remove-Item -LiteralPath $staging -Recurse -Force }
    if (-not $finished -and (Test-Path -LiteralPath $temporary)) { Remove-Item -LiteralPath $temporary -Force }
}
Write-Host "Created $disk"
