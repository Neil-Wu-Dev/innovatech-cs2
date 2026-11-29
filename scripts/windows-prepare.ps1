#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory = $true)][string]$TunnelName,
    [string]$CertificatePath = "$env:USERPROFILE\cs2-winrm.cer"
)
$ErrorActionPreference = 'Stop'
$wg = Get-NetIPAddress -InterfaceAlias $TunnelName -AddressFamily IPv4 |
    Where-Object IPAddress -eq '10.73.0.2'
if (-not $wg) { throw 'Activate the workstation CS2 WireGuard tunnel first.' }

if (-not (Get-DnsClientNrptRule | Where-Object DisplayName -eq 'CS2 Private DNS')) {
    Add-DnsClientNrptRule -DisplayName 'CS2 Private DNS' -Namespace '.cs2.internal' -NameServers '10.73.0.1'
}
$cert = Get-ChildItem Cert:\LocalMachine\My |
    Where-Object { $_.FriendlyName -eq 'Innovatech CS2 WinRM' -and $_.NotAfter -gt (Get-Date).AddDays(1) } |
    Select-Object -First 1
if (-not $cert) {
    $cert = New-SelfSignedCertificate -DnsName 'windows.cs2.internal' -CertStoreLocation Cert:\LocalMachine\My -FriendlyName 'Innovatech CS2 WinRM' -Type SSLServerAuthentication -NotAfter (Get-Date).AddYears(1)
}
Enable-PSRemoting -SkipNetworkProfileCheck -Force
Get-NetFirewallRule -Name 'WINRM-*' -ErrorAction SilentlyContinue | Disable-NetFirewallRule
Get-ChildItem WSMan:\localhost\Listener |
    Where-Object { $_.Keys -contains 'Transport=HTTP' } | Remove-Item -Recurse -Force
$https = Get-ChildItem WSMan:\localhost\Listener | Where-Object { $_.Keys -contains 'Transport=HTTPS' }
if ($https) { $https | Remove-Item -Recurse -Force }
New-Item WSMan:\localhost\Listener -Address 'IP:10.73.0.2' -Transport HTTPS -HostName 'windows.cs2.internal' -CertificateThumbPrint $cert.Thumbprint -Force | Out-Null
if (-not (Get-NetFirewallRule -Name 'CS2-WinRM-HTTPS' -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -Name 'CS2-WinRM-HTTPS' -DisplayName 'CS2 WinRM over WireGuard' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 5986 -LocalAddress 10.73.0.2 -RemoteAddress 10.73.0.4 -Profile Any | Out-Null
}
Set-Item WSMan:\localhost\Service\Auth\Basic -Value $false
Set-Item WSMan:\localhost\Service\AllowUnencrypted -Value $false
Set-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name LocalAccountTokenFilterPolicy -Type DWord -Value 1
Set-Service WinRM -StartupType Automatic
& auditpol.exe /set '/subcategory:{0CCE9215-69AE-11D9-BED3-505054503030}' /failure:enable
if ($LASTEXITCODE -ne 0) { throw 'Could not enable failure auditing for Logon.' }
Export-Certificate -Cert $cert -FilePath $CertificatePath
Resolve-DnsName monitoring.cs2.internal
