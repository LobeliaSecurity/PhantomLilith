Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:Repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$script:Prefix = 'PL-'
$script:NatName = 'PL-nat'
$script:NatPrefix = '10.214.0.0/24'
$script:NatHost = '10.214.0.1'
$script:BrokerPort = 47800
$script:PrivateRanges = @(
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
    '172.16.0.0/12', '192.168.0.0/16', '224.0.0.0/4', '240.0.0.0/4'
)

function Assert-PLAdmin {
    $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script from an elevated PowerShell.'
    }
}

function Invoke-PLCli {
    param([Parameter(Mandatory)][string[]]$Arguments)
    Push-Location $script:Repo
    try {
        $output = & python -m phantomlilith.remote @Arguments
        if ($LASTEXITCODE -ne 0) { throw "phantomlilith.remote $($Arguments[0]) failed" }
        return $output
    } finally { Pop-Location }
}

function Get-PLPolicy {
    param([Parameter(Mandatory)][string]$Config, [Parameter(Mandatory)][string]$Name)
    $path = (Resolve-Path -LiteralPath $Config).Path
    return (Invoke-PLCli @('check-config', '--config', $path, '--vm', $Name)) | ConvertFrom-Json
}

function Get-PLLedger {
    param([Parameter(Mandatory)][string]$Root)
    $path = Join-Path $Root 'ledger.json'
    if (-not (Test-Path -LiteralPath $path)) { return @() }
    $items = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
    return @($items | ForEach-Object { $_ })
}

function Save-PLLedger {
    param([Parameter(Mandatory)][string]$Root, [AllowEmptyCollection()][object[]]$Entries)
    $path = Join-Path $Root 'ledger.json'
    ConvertTo-Json -InputObject @($Entries) -Depth 4 | Set-Content -LiteralPath "$path.new" -Encoding UTF8
    Move-Item -LiteralPath "$path.new" -Destination $path -Force
}

function Get-PLVm {
    # A VM is ours only when the prefix, the ledger, and the VM id all agree.
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Name)
    $entry = @(Get-PLLedger $Root | Where-Object { $_.name -eq $Name })
    if ($entry.Count -ne 1) { throw "VM '$Name' is not in the ledger." }
    $vm = Get-VM -Name "$script:Prefix$Name"
    if (@($vm).Count -ne 1 -or $vm.Id.ToString() -ne $entry[0].vmId) {
        throw "VM '$Name' does not match the ledger. Nothing was changed."
    }
    return [pscustomobject]@{ Entry = $entry[0]; Vm = $vm; Folder = (Join-Path $Root "vms\$Name") }
}

function Get-PLAddress {
    param([Parameter(Mandatory)][int]$Index)
    return [pscustomobject]@{
        ManagementHost  = "10.213.$Index.1"
        ManagementGuest = "10.213.$Index.2"
        ExternalGuest   = "10.214.0.$($Index + 1)"
    }
}

function Test-PLRouteConflict {
    param([Parameter(Mandatory)][string]$Pattern, [string]$OwnInterface = '')
    $routes = Get-NetRoute -AddressFamily IPv4 | Where-Object {
        $_.DestinationPrefix -like $Pattern -and $_.InterfaceAlias -ne $OwnInterface
    }
    if ($routes) { throw "Address range $Pattern is already used by $(@($routes)[0].InterfaceAlias)." }
}

function Set-PLHostFirewall {
    # Block rules win over allow rules. Replies to host connections still pass.
    param([Parameter(Mandatory)][string]$Switch)
    $name = "PhantomLilith-block-$Switch"
    Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    New-NetFirewallRule -Name $name -DisplayName $name -Direction Inbound -Action Block `
        -Profile Any -InterfaceAlias "vEthernet ($Switch)" | Out-Null
}

function New-PLManagementSwitch {
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][int]$Index)
    $switch = "$($script:Prefix)mgmt-$Name"
    if (Get-VMSwitch -Name $switch -ErrorAction SilentlyContinue) { throw "Switch $switch already exists." }
    Test-PLRouteConflict "10.213.$Index.*"
    New-VMSwitch -Name $switch -SwitchType Internal | Out-Null
    Set-PLHostFirewall $switch
    New-NetIPAddress -InterfaceAlias "vEthernet ($switch)" -PrefixLength 30 `
        -IPAddress (Get-PLAddress $Index).ManagementHost | Out-Null
    return $switch
}

function Initialize-PLNat {
    $alias = "vEthernet ($script:NatName)"
    $nat = Get-NetNat -Name $script:NatName -ErrorAction SilentlyContinue
    if (-not $nat -and (Get-NetNat)) {
        throw 'Another NetNat exists. It was left unchanged; remove it yourself to use this feature.'
    }
    Test-PLRouteConflict '10.214.0.*' $alias
    if (-not (Get-VMSwitch -Name $script:NatName -ErrorAction SilentlyContinue)) {
        New-VMSwitch -Name $script:NatName -SwitchType Internal | Out-Null
        New-NetIPAddress -InterfaceAlias $alias -IPAddress $script:NatHost -PrefixLength 24 | Out-Null
    }
    Set-PLHostFirewall $script:NatName
    if (-not $nat) {
        New-NetNat -Name $script:NatName -InternalIPInterfaceAddressPrefix $script:NatPrefix | Out-Null
    }
}

function Set-PLManagementAcl {
    # The management NIC may only exchange packets with the host address.
    param([Parameter(Mandatory)]$Adapter, [Parameter(Mandatory)][string]$HostAddress)
    foreach ($direction in 'Inbound', 'Outbound') {
        Add-VMNetworkAdapterExtendedAcl -VMNetworkAdapter $Adapter -Action Deny -Direction $direction -Weight 1
        Add-VMNetworkAdapterExtendedAcl -VMNetworkAdapter $Adapter -Action Allow -Direction $direction `
            -RemoteIPAddress $HostAddress -Weight 10
    }
}

function Set-PLExternalNetwork {
    <# Always disconnects first, so a failure leaves the VM offline.
       Without -ConfigureHost it needs no elevation but requires an existing NAT. #>
    param(
        [Parameter(Mandatory)]$Owned,
        [Parameter(Mandatory)]$Network,
        [switch]$ConfigureHost
    )
    $adapter = Get-VMNetworkAdapter -VM $Owned.Vm -Name 'external'
    Disconnect-VMNetworkAdapter -VMNetworkAdapter $adapter
    Get-VMNetworkAdapterExtendedAcl -VMNetworkAdapter $adapter | Remove-VMNetworkAdapterExtendedAcl
    if ($Network.mode -eq 'off') { return }
    if ($Network.mode -notin 'internet', 'internet_and_lan') { throw "Unknown network mode $($Network.mode)" }
    if ($ConfigureHost) { Initialize-PLNat }
    elseif (-not (Get-VMSwitch -Name $script:NatName -ErrorAction SilentlyContinue)) {
        throw 'The NAT switch is missing. Run Set-AgentVMNetwork.ps1 as administrator.'
    }

    $hostAddresses = @(Get-NetIPAddress -AddressFamily IPv4 | ForEach-Object { "$($_.IPAddress)/32" })
    $denied = $hostAddresses + @('10.213.0.0/16', $script:NatPrefix, '::/0')
    if ($Network.mode -eq 'internet') { $denied += $script:PrivateRanges }
    else { $denied += @('0.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '224.0.0.0/4', '240.0.0.0/4') }
    $weight = 100
    foreach ($range in ($denied | Select-Object -Unique)) {
        foreach ($direction in 'Inbound', 'Outbound') {
            Add-VMNetworkAdapterExtendedAcl -VMNetworkAdapter $adapter -Action Deny `
                -Direction $direction -RemoteIPAddress $range -Weight $weight
            $weight++
        }
    }
    $rules = @(Get-VMNetworkAdapterExtendedAcl -VMNetworkAdapter $adapter)
    if ($rules.Count -ne ($weight - 100)) { throw 'The network rules were not applied completely.' }
    Connect-VMNetworkAdapter -VMNetworkAdapter $adapter -SwitchName $script:NatName
}

function New-PLPassword {
    $bytes = New-Object byte[] 24
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $random.GetBytes($bytes) } finally { $random.Dispose() }
    return 'aA1!' + [Convert]::ToBase64String($bytes)
}

function New-PLToken {
    $bytes = New-Object byte[] 32
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $random.GetBytes($bytes) } finally { $random.Dispose() }
    return [Convert]::ToBase64String($bytes)
}

function New-PLCredential {
    param([Parameter(Mandatory)][string]$Password)
    $secure = ConvertTo-SecureString $Password -AsPlainText -Force
    return New-Object Management.Automation.PSCredential('PLAdmin', $secure)
}

function Wait-PLGuest {
    param([Parameter(Mandatory)]$Vm, [Parameter(Mandatory)]$Credential, [int]$Minutes = 30)
    $deadline = (Get-Date).AddMinutes($Minutes)
    # The error has no distinct type or id, so compare with PowerShell's own localized text.
    $invalid = $null
    $strings = [psobject].Assembly.GetType('RemotingErrorIdStrings')
    if ($strings) {
        $property = $strings.GetProperty('InvalidCredential', [Reflection.BindingFlags]'Static,NonPublic,Public')
        if ($property) { $invalid = $property.GetValue($null) }
    }
    $rejectedSince = $null
    while ($true) {
        try {
            $ready = Invoke-Command -VMId $Vm.Id -Credential $Credential -ScriptBlock {
                (Get-ItemProperty 'HKLM:\SYSTEM\Setup').SystemSetupInProgress -eq 0
            }
            if ($ready) { return }
            $rejectedSince = $null
        } catch {
            if ($invalid -and $_.Exception.Message.Contains($invalid)) {
                # Allow some time: sign-in can fail briefly while Windows starts.
                if (-not $rejectedSince) { $rejectedSince = Get-Date }
                if ((Get-Date) -gt $rejectedSince.AddSeconds(45)) {
                    throw (New-Object Security.Authentication.InvalidCredentialException `
                            "The guest rejected the user name or password for '$($Credential.UserName)'.")
                }
            } else { $rejectedSince = $null }
            if ((Get-Date) -gt $deadline) { throw "The guest did not become ready: $_" }
        }
        if ((Get-Date) -gt $deadline) { throw 'Windows setup did not finish in time.' }
        Start-Sleep -Seconds 5
    }
}

function Stop-PLGuest {
    # Shut Windows down cleanly. Restart-VM would reset it and could lose recent writes.
    param([Parameter(Mandatory)]$Vm, [int]$Minutes = 5)
    Stop-VM -VM $Vm -Force
    $deadline = (Get-Date).AddMinutes($Minutes)
    while ((Get-VM -Id $Vm.Id).State -ne 'Off') {
        if ((Get-Date) -gt $deadline) { throw 'The guest did not shut down.' }
        Start-Sleep -Seconds 1
    }
}

function New-PLPayload {
    # Build the C:\PhantomLilith folder used by every guest.
    param([Parameter(Mandatory)][string]$PythonZip, [Parameter(Mandatory)][string]$Destination)
    New-Item -ItemType Directory -Path "$Destination\app" -Force | Out-Null
    Expand-Archive -LiteralPath $PythonZip -DestinationPath "$Destination\python"
    $pth = @(Get-ChildItem "$Destination\python" -Filter 'python*._pth')
    if ($pth.Count -ne 1) { throw 'PythonZip is not the embeddable package.' }
    # Start with a newline: the original last line may not end with one.
    [IO.File]::AppendAllText($pth[0].FullName, "`r`n..\app`r`n")
    Copy-Item (Join-Path $script:Repo 'phantomlilith') "$Destination\app\phantomlilith" -Recurse
    Get-ChildItem "$Destination\app" -Recurse -Directory -Filter '__pycache__' | Remove-Item -Recurse -Force
    Set-Content "$Destination\guest-image.marker" 'PhantomLilith guest' -Encoding Ascii
}

function Protect-PLRoot {
    param([Parameter(Mandatory)][string]$Root)
    New-Item -ItemType Directory -Path (Join-Path $Root 'base') -Force | Out-Null
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    & icacls.exe $Root /inheritance:r /grant:r "*${sid}:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not protect the VM folder.' }
}

function Wait-PLRoles {
    <# Wait until both workers listen. Windows can stall for minutes
       during the first sign-in of a new VM; a restart has been seen to clear it.
       The broker cannot listen yet: its address needs a connected NIC. #>
    param([Parameter(Mandatory)]$Vm, [Parameter(Mandatory)]$Credential, [int]$Restarts = 2)
    for ($attempt = 0; ; $attempt++) {
        Wait-PLGuest $Vm $Credential 10
        $deadline = (Get-Date).AddMinutes(5)
        while ((Get-Date) -lt $deadline) {
            # netstat, because CIM cmdlets can hang during the stall.
            $ports = @(Invoke-Command -VMId $Vm.Id -Credential $Credential -ErrorAction SilentlyContinue -ScriptBlock {
                netstat.exe -ano -p tcp | Select-String ':(4780[12])\s.*LISTENING' |
                    ForEach-Object { $_.Matches[0].Groups[1].Value } | Select-Object -Unique
            })
            if ($ports.Count -eq 2) { return }
            Start-Sleep -Seconds 5
        }
        if ($attempt -ge $Restarts) { throw "Only these ports are listening in the guest: $($ports -join ', ')" }
        Write-Host 'The guest services are not ready after 5 minutes. Restarting the VM.'
        try { Stop-PLGuest $Vm 2 }
        catch {
            Write-Host 'Windows did not shut down. Turning the VM off.'
            Stop-VM -VM $Vm -TurnOff -Force
        }
        Start-VM -VM $Vm
    }
}

function Initialize-PLGuest {
    <# Start from a fresh disk. Both NICs stay disconnected until the current
       policy is installed. #>
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)]$Owned,
        [Parameter(Mandatory)]$Policy,
        [Parameter(Mandatory)][string]$Config,
        [switch]$ConfigureHost
    )
    $vm = $Owned.Vm
    $address = Get-PLAddress $Owned.Entry.index
    $management = Get-VMNetworkAdapter -VM $vm -Name 'management'
    $external = Get-VMNetworkAdapter -VM $vm -Name 'external'
    if ($vm.State -ne 'Off') { Stop-VM -VM $vm -TurnOff -Force }
    Disconnect-VMNetworkAdapter -VMNetworkAdapter $management
    Disconnect-VMNetworkAdapter -VMNetworkAdapter $external

    $disk = Join-Path $Owned.Folder 'disk.vhdx'
    Get-VMHardDiskDrive -VM $vm | Remove-VMHardDiskDrive
    if (Test-Path -LiteralPath $disk) { Remove-Item -LiteralPath $disk -Force }
    New-VHD -Path $disk -ParentPath (Join-Path $Root 'base\base.vhdx') -Differencing | Out-Null
    Add-VMHardDiskDrive -VM $vm -Path $disk
    Set-VMFirmware -VM $vm -FirstBootDevice (Get-VMHardDiskDrive -VM $vm)

    $certificate = Join-Path $Owned.Folder ('server-' + [Guid]::NewGuid().ToString('N'))
    Invoke-PLCli @('issue-server', '--ca-dir', (Join-Path $Root 'ca'), '--out', $certificate,
        '--name', $Owned.Entry.name, '--ip', $address.ManagementGuest) | Out-Null
    $admin = Get-Content -LiteralPath (Join-Path $Root 'admin.json') -Raw | ConvertFrom-Json

    Start-VM -VM $vm
    $initial = Import-Clixml -LiteralPath (Join-Path $Root 'base\credential.xml')
    Wait-PLGuest $vm $initial
    $password = New-PLPassword
    $settings = @{
        AdminPassword  = $password
        VmName         = $Owned.Entry.name
        Policy         = ($Policy.policy | ConvertTo-Json -Depth 8 -Compress)
        CaPem          = [IO.File]::ReadAllText((Join-Path $Root 'ca\ca.pem'))
        CertPem        = [IO.File]::ReadAllText((Join-Path $certificate 'cert.pem'))
        KeyPem         = [IO.File]::ReadAllText((Join-Path $certificate 'key.pem'))
        AdminSha256    = $admin.sha256
        DesktopToken   = New-PLToken
        ExecToken      = New-PLToken
        BrokerPort     = $script:BrokerPort
        ManagementMac  = (Get-VMNetworkAdapter -VM $vm -Name 'management').MacAddress
        ExternalMac    = (Get-VMNetworkAdapter -VM $vm -Name 'external').MacAddress
        ManagementIp   = $address.ManagementGuest
        ManagementHost = $address.ManagementHost
        ExternalIp     = $address.ExternalGuest
        ExternalGate   = $script:NatHost
        Dns            = @($Policy.network.dns)
    }
    # Save first: the guest changes its password during the next call.
    $credential = New-PLCredential $password
    $credential | Export-Clixml -LiteralPath (Join-Path $Owned.Folder 'credential.xml')
    Invoke-Command -VMId $vm.Id -Credential $initial -ArgumentList $settings `
        -FilePath (Join-Path $PSScriptRoot 'Guest-Setup.ps1')
    Remove-Item -LiteralPath (Join-Path $certificate 'key.pem') -Force
    Get-ChildItem -LiteralPath $Owned.Folder -Directory -Filter 'server-*' |
        Where-Object { $_.FullName -ne $certificate } | Remove-Item -Recurse -Force
    Stop-PLGuest $vm
    Start-VM -VM $vm
    Wait-PLRoles $vm $credential

    Connect-VMNetworkAdapter -VMNetworkAdapter $management -SwitchName $Owned.Entry.switch
    Start-Sleep -Seconds 5
    # Start it now instead of waiting for the task's own retry.
    Invoke-Command -VMId $vm.Id -Credential $credential -ScriptBlock {
        schtasks.exe /run /tn 'PhantomLilith-broker' | Out-Null
    }
    Send-PLPolicy -Root $Root -Owned $Owned -Config $Config
    Set-PLExternalNetwork -Owned $Owned -Network $Policy.network -ConfigureHost:$ConfigureHost
}

function Send-PLPolicy {
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)]$Owned,
        [Parameter(Mandatory)][string]$Config,
        [int]$Attempts = 24
    )
    $arguments = @('push-policy', '--host', (Get-PLAddress $Owned.Entry.index).ManagementGuest,
        '--port', "$script:BrokerPort", '--ca', (Join-Path $Root 'ca\ca.pem'),
        '--cert', (Join-Path $Root 'admin\cert.pem'), '--key', (Join-Path $Root 'admin\key.pem'),
        '--config', (Resolve-Path -LiteralPath $Config).Path, '--vm', $Owned.Entry.name)
    for ($attempt = 1; ; $attempt++) {
        try { Invoke-PLCli $arguments | Out-Null; return }
        catch { if ($attempt -ge $Attempts) { throw } }
        Start-Sleep -Seconds 5
    }
}

Export-ModuleMember -Function *-PL*
