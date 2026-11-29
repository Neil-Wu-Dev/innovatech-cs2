#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
if (-not ('Cs2LocalLogin' -as [type])) {
    Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class Cs2LocalLogin {
    [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool LogonUser(string user, string domain, string password, int type, int provider, out IntPtr token);
    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CloseHandle(IntPtr token);
}
'@
}
$testUser = 'cs2test' + (New-Guid).ToString('N').Substring(0, 8)
$start = Get-Date
1..5 | ForEach-Object {
    $token = [IntPtr]::Zero
    if ([Cs2LocalLogin]::LogonUser($testUser, '.', 'cs2-test-not-a-real-password', 2, 0, [ref]$token)) {
        [Cs2LocalLogin]::CloseHandle($token) | Out-Null
        throw 'Unexpected test login success.'
    }
}
Start-Sleep -Seconds 2
$events = @(Get-WinEvent -FilterHashtable @{LogName = 'Security'; Id = 4625; StartTime = $start} |
    Where-Object { $_.ToXml().Contains($testUser) })
$events | Select-Object TimeCreated, Id, MachineName
if ($events.Count -lt 5) { throw 'Expected five local Security events. Check Audit Logon failure auditing.' }
