# Runs inside a new VM through PowerShell Direct. Do not run this on the host.
param([Parameter(Mandatory)][hashtable]$Settings)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$base = 'C:\PhantomLilith'
if (-not (Test-Path "$base\guest-image.marker")) { throw 'This is not a PhantomLilith guest image.' }
$python = "$base\python\python.exe"
$secrets = "$base\secrets"
$work = 'C:\PhantomLilithWork'
$utf8 = New-Object Text.UTF8Encoding($false)

function Invoke-Native([string]$File, [string[]]$Arguments) {
    & $File @Arguments | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "$File failed with exit code $LASTEXITCODE" }
}

function New-Password {
    $bytes = New-Object byte[] 24
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $random.GetBytes($bytes) } finally { $random.Dispose() }
    'aA1!' + [Convert]::ToBase64String($bytes)
}

# Separate non-administrator accounts for each role.
$accounts = @{}
foreach ($name in 'plbroker', 'pldesktop', 'plexec') {
    $password = New-Password
    $user = New-LocalUser -Name $name -Password (ConvertTo-SecureString $password -AsPlainText -Force) `
        -PasswordNeverExpires -UserMayNotChangePassword
    Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $user
    $accounts[$name] = @{ Password = $password; Sid = $user.SID.Value }
}

function Protect-Path([string]$Path, [string[]]$Grants) {
    Invoke-Native icacls.exe (@($Path, '/inheritance:r', '/grant:r',
        '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F') + $Grants)
}
$brokerSid, $desktopSid, $execSid = 'plbroker', 'pldesktop', 'plexec' | ForEach-Object { $accounts[$_].Sid }
Protect-Path $base @('*S-1-5-32-545:(OI)(CI)RX')
foreach ($item in @(
        @("$secrets\broker", @("*${brokerSid}:(OI)(CI)R")),
        @("$secrets\desktop", @("*${brokerSid}:(OI)(CI)R", "*${desktopSid}:(OI)(CI)R")),
        @("$secrets\exec", @("*${brokerSid}:(OI)(CI)R", "*${execSid}:(OI)(CI)R")),
        @("$base\audit", @("*${brokerSid}:(OI)(CI)M")),
        @($work, @("*${execSid}:(OI)(CI)M")))) {
    New-Item -ItemType Directory -Path $item[0] -Force | Out-Null
    Protect-Path $item[0] $item[1]
}
[IO.File]::WriteAllText("$secrets\broker\ca.pem", $Settings.CaPem, $utf8)
[IO.File]::WriteAllText("$secrets\broker\cert.pem", $Settings.CertPem, $utf8)
[IO.File]::WriteAllText("$secrets\broker\key.pem", $Settings.KeyPem, $utf8)
[IO.File]::WriteAllText("$secrets\broker\policy.json", $Settings.Policy, $utf8)
[IO.File]::WriteAllBytes("$secrets\desktop\token", [Convert]::FromBase64String($Settings.DesktopToken))
[IO.File]::WriteAllBytes("$secrets\exec\token", [Convert]::FromBase64String($Settings.ExecToken))

# Broker and exec run without a desktop session, which needs the batch logon right.
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
public static class PLLsa {
    [StructLayout(LayoutKind.Sequential)] struct Text { public ushort Length, Max; public IntPtr Buffer; }
    [StructLayout(LayoutKind.Sequential)] struct Attributes {
        public int Length; public IntPtr Root, Name; public int Flags; public IntPtr Security, Quality; }
    [DllImport("advapi32.dll")] static extern int LsaOpenPolicy(IntPtr system, ref Attributes a, int access, out IntPtr policy);
    [DllImport("advapi32.dll")] static extern int LsaStorePrivateData(IntPtr policy, ref Text key, ref Text data);
    [DllImport("advapi32.dll")] static extern int LsaAddAccountRights(IntPtr policy, byte[] sid, Text[] rights, int count);
    [DllImport("advapi32.dll")] static extern int LsaClose(IntPtr policy);
    [DllImport("advapi32.dll")] static extern int LsaNtStatusToWinError(int status);
    static Text Make(string value) {
        return new Text { Length = (ushort)(value.Length * 2), Max = (ushort)(value.Length * 2 + 2),
                          Buffer = Marshal.StringToHGlobalUni(value) };
    }
    static void Check(int status) { if (status != 0) throw new Win32Exception(LsaNtStatusToWinError(status)); }
    static IntPtr Open() {
        var a = new Attributes(); a.Length = Marshal.SizeOf(typeof(Attributes));
        IntPtr policy; Check(LsaOpenPolicy(IntPtr.Zero, ref a, 0x000F0FFF, out policy)); return policy;
    }
    public static void StoreSecret(string name, string value) {
        IntPtr policy = Open(); Text k = Make(name), v = Make(value);
        try { Check(LsaStorePrivateData(policy, ref k, ref v)); }
        finally { Marshal.FreeHGlobal(k.Buffer); Marshal.ZeroFreeGlobalAllocUnicode(v.Buffer); LsaClose(policy); }
    }
    public static void AddRight(string sid, string right) {
        var id = new SecurityIdentifier(sid); var bytes = new byte[id.BinaryLength]; id.GetBinaryForm(bytes, 0);
        IntPtr policy = Open(); Text r = Make(right);
        try { Check(LsaAddAccountRights(policy, bytes, new[] { r }, 1)); }
        finally { Marshal.FreeHGlobal(r.Buffer); LsaClose(policy); }
    }
}
'@
[PLLsa]::AddRight($brokerSid, 'SeBatchLogonRight')
[PLLsa]::AddRight($execSid, 'SeBatchLogonRight')

# Sign in automatically. The password is an LSA secret, not readable registry text.
$winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
[PLLsa]::StoreSecret('DefaultPassword', $accounts['pldesktop'].Password)
Remove-ItemProperty $winlogon -Name DefaultPassword, AutoLogonCount -ErrorAction SilentlyContinue
Set-ItemProperty $winlogon -Name AutoAdminLogon -Value '1'
Set-ItemProperty $winlogon -Name DefaultUserName -Value 'pldesktop'
Set-ItemProperty $winlogon -Name DefaultDomainName -Value $env:COMPUTERNAME
$system = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
Set-ItemProperty $system -Name DisableLockWorkstation -Value 1 -Type DWord
Set-ItemProperty $system -Name InactivityTimeoutSecs -Value 0 -Type DWord
$oobe = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OOBE'
New-Item $oobe -Force | Out-Null
Set-ItemProperty $oobe -Name DisablePrivacyExperience -Value 1 -Type DWord
foreach ($option in 'monitor-timeout-ac', 'standby-timeout-ac', 'hibernate-timeout-ac') {
    Invoke-Native powercfg.exe @('/change', $option, '0')
}

# Fixed addresses, applied by the restart that follows this script. The NICs are
# disconnected now, and New-NetIPAddress and netsh leave DHCP enabled in that state.
function Set-Nic([string]$Mac, [string]$Ip, [string]$Mask, [string]$Gateway, [string[]]$Dns) {
    $nic = @(Get-NetAdapter -IncludeHidden | Where-Object { $_.MacAddress -and $_.MacAddress.Replace('-', '') -eq $Mac })
    if ($nic.Count -ne 1) { throw "Network adapter $Mac was not found." }
    Disable-NetAdapterBinding -Name $nic[0].Name -ComponentID ms_tcpip6
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$($nic[0].InterfaceGuid)"
    if (-not (Test-Path $key)) { throw "TCP/IP settings for $Mac were not found." }
    Set-ItemProperty $key -Name EnableDHCP -Value 0 -Type DWord
    Set-ItemProperty $key -Name IPAddress -Value ([string[]]@($Ip)) -Type MultiString
    Set-ItemProperty $key -Name SubnetMask -Value ([string[]]@($Mask)) -Type MultiString
    Set-ItemProperty $key -Name DefaultGateway -Value ([string[]]@($Gateway | Where-Object { $_ })) -Type MultiString
    Set-ItemProperty $key -Name NameServer -Value (@($Dns | Where-Object { $_ }) -join ',') -Type String
}
Set-Nic $Settings.ManagementMac $Settings.ManagementIp '255.255.255.252' '' @()
Set-Nic $Settings.ExternalMac $Settings.ExternalIp '255.255.255.0' $Settings.ExternalGate @($Settings.Dns)
New-NetFirewallRule -Name 'PhantomLilith-broker' -DisplayName 'PhantomLilith broker' -Direction Inbound `
    -Action Allow -Profile Any -Protocol TCP -LocalPort $Settings.BrokerPort `
    -RemoteAddress $Settings.ManagementHost -Program $python | Out-Null

function Register-Role([string]$Name, [string]$Account, [string]$Arguments, [switch]$Interactive) {
    $executable = if ($Interactive) { "$base\python\pythonw.exe" } else { $python }
    $action = New-ScheduledTaskAction -Execute $executable -WorkingDirectory $base `
        -Argument "-m phantomlilith.remote $Arguments"
    $options = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 `
        -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew `
        -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
    $task = @{ TaskName = "PhantomLilith-$Name"; Action = $action; Settings = $options }
    if ($Interactive) {
        $task.Trigger = New-ScheduledTaskTrigger -AtLogOn -User $Account
        $task.Principal = New-ScheduledTaskPrincipal -UserId $Account -LogonType Interactive -RunLevel Limited
    } else {
        $task.Trigger = New-ScheduledTaskTrigger -AtStartup
        $task.User = $Account
        $task.Password = $accounts[$Account].Password
        $task.RunLevel = 'Limited'
    }
    Register-ScheduledTask @task | Out-Null
}
Register-Role 'desktop' 'pldesktop' "desktop-worker --port 47801 --token $secrets\desktop\token" -Interactive
Register-Role 'exec' 'plexec' "exec-worker --port 47802 --token $secrets\exec\token --root $work"
Register-Role 'broker' 'plbroker' (@(
        "broker --host $($Settings.ManagementIp) --port $($Settings.BrokerPort)",
        "--ca $secrets\broker\ca.pem --cert $secrets\broker\cert.pem --key $secrets\broker\key.pem",
        "--config $secrets\broker\policy.json --vm $($Settings.VmName) --admin-sha256 $($Settings.AdminSha256)",
        "--desktop-port 47801 --desktop-token $secrets\desktop\token",
        "--exec-port 47802 --exec-token $secrets\exec\token --audit $base\audit\audit.jsonl") -join ' ')

Remove-Item 'C:\Windows\Panther\unattend.xml', 'C:\Windows\System32\Sysprep\unattend.xml' -Force -ErrorAction SilentlyContinue
Set-LocalUser -Name 'PLAdmin' -Password (ConvertTo-SecureString $Settings.AdminPassword -AsPlainText -Force)
