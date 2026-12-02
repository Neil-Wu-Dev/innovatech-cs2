#Requires -Version 5.1
[CmdletBinding()]
param([switch]$Preflight, [switch]$BootstrapSoar, [switch]$NetworkOnly)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'powershell-compat.ps1')
$PSNativeCommandUseErrorActionPreference = $false

function Get-RequiredSetting([string]$Name, [string]$Pattern) {
    $value = [Environment]::GetEnvironmentVariable($Name)
    if (!$value -or $value -cnotmatch $Pattern) { throw "Missing or invalid $Name." }
    $value
}

$windows = [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
$architecture = if ($PSVersionTable.PSEdition -eq 'Desktop') {
    if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
} else {
    [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
}
if (!$windows -or $architecture -notin 'AMD64', 'X64') {
    throw 'The CS2 deployment requires Windows x64.'
}
if ($env:RUNNER_NAME -cne 'innovatech-cs2-runner') {
    throw 'The selected runner is not innovatech-cs2-runner.'
}
foreach ($name in 'aws', 'git', 'ssh', 'scp', 'ssh-keygen') {
    Get-Command $name -ErrorAction Stop | Out-Null
}
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$account = Get-RequiredSetting CS2_AWS_ACCOUNT '^228755392058$'
$region = Get-RequiredSetting CS2_AWS_REGION '^eu-west-1$'
$role = Get-RequiredSetting CS2_ROLE_ARN '^arn:aws:iam::228755392058:role/innovatech-cs2-github-deploy$'
$management = if ($env:CS2_MANAGEMENT_HOST) { $env:CS2_MANAGEMENT_HOST } else { '127.0.0.1' }
$managementUser = if ($env:CS2_MANAGEMENT_USER) { $env:CS2_MANAGEMENT_USER } else { 'cs2admin' }
$managementPort = if ($env:CS2_MANAGEMENT_PORT) { [int]$env:CS2_MANAGEMENT_PORT } else { 52221 }
if ($management -cne '127.0.0.1' -or $managementUser -cne 'cs2admin' -or $managementPort -ne 52221) {
    throw 'Service rollout requires the pinned CS2 Management loopback SSH binding.'
}
$root = [IO.Path]::GetFullPath($(if ($env:CS2_DEPLOY_ROOT) { $env:CS2_DEPLOY_ROOT } else { 'D:\CS2Deployment' }))
$root = (Resolve-Path -LiteralPath $root).Path
$temp = [IO.Path]::GetFullPath((Get-RequiredSetting RUNNER_TEMP '^[A-Za-z]:[\\/][^"\r\n]+$'))
$inside = { param($path, $parent) $path.Equals($parent, 'OrdinalIgnoreCase') -or
    $path.StartsWith($parent.TrimEnd('\') + '\', 'OrdinalIgnoreCase') }
foreach ($ephemeral in @($repo, $temp, (Split-Path $temp -Parent))) {
    if (& $inside $root $ephemeral) { throw 'CS2 deployment state must be outside the runner work directory.' }
}
if ((Get-Item -LiteralPath $root).Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw 'The deployment root must be a real directory on the runner.'
}
if ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($root)).DriveType -ne 'Fixed') {
    throw 'The deployment root must be on a fixed local drive.'
}

$state = Join-Path $root 'innovatech-cs2.tfstate'
$binding = Join-Path $root 'sandbox-target.json'
$identity = Join-Path $root 'management-ssh.key'
$cloudKey = Join-Path $root 'cs2-ec2-admin'
$peerFile = 'D:\CS2-Script2\vpn-public-keys.json'
$localSettings = 'D:\CS2-Script2\settings.json'
if (!(Test-Path -LiteralPath $peerFile -PathType Leaf) -or !(Test-Path -LiteralPath $localSettings -PathType Leaf)) {
    throw 'Missing existing local guest bindings or public WireGuard peers.'
}
$peerKeys = Get-Content -Encoding UTF8 -LiteralPath $peerFile -Raw | ConvertFrom-Cs2Json -AsHashtable
$local = Get-Content -Encoding UTF8 -LiteralPath $localSettings -Raw | ConvertFrom-Cs2Json -AsHashtable
$peerList = @($peerKeys['management'], $peerKeys['client-1'], $peerKeys['client-2'])
if ($peerKeys.Count -ne 3 -or @($peerList | Select-Object -Unique).Count -ne 3 -or
    @($peerList | Where-Object { $_ -cnotmatch '^[A-Za-z0-9+/]{43}=$' }).Count) { throw 'Invalid local public peers.' }
if ($local.management.machine_id_sha256 -cnotmatch '^[0-9a-f]{64}$') { throw 'Missing pinned Management identity.' }

$knownHosts = Join-Path $root 'management-known-hosts'
foreach ($file in @($identity, $knownHosts, $cloudKey, $state, $binding)) {
    if (Test-Path -LiteralPath $file) {
        $item = Get-Item -LiteralPath $file -Force
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Expected a regular deployment file: $file"
        }
    } elseif ($file -notin @($state, $binding)) {
        throw "Missing deployment input: $file"
    }
}
if (Test-Path -LiteralPath $binding) {
    $target = Get-Content -Encoding UTF8 -Raw -LiteralPath $binding | ConvertFrom-Json
    if ($target.account -cne $account -or $target.region -cne $region) {
        throw 'The persistent CS2 state directory is bound to another AWS account or region.'
    }
}
if (!(Test-Path -LiteralPath $state) -or !(Test-Path -LiteralPath $binding)) {
    throw 'Service rollout requires the existing bound CS2 Terraform State.'
}
$commit = Get-RequiredSetting GITHUB_SHA '^[0-9a-f]{40}$'
if ((Invoke-Native git @('-C', $repo, 'rev-parse', 'HEAD')).Trim() -cne $commit) {
    throw 'The checked-out commit does not match the deployment commit.'
}
$runDir = Join-Path $temp ("cs2-" + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $runDir
$sshConfig = Join-Path $runDir 'ssh_config'
$identityPath = $identity.Replace('\', '/')
$hostsPath = $knownHosts.Replace('\', '/')
@"
Host cs2-management
    HostName $management
    User $managementUser
    Port $managementPort
    IdentityFile "$identityPath"
    IdentityAgent none
    UpdateHostKeys no
    UserKnownHostsFile "$hostsPath"
    GlobalKnownHostsFile none
    StrictHostKeyChecking yes
    BatchMode yes
    IdentitiesOnly yes
    ForwardAgent no
    ConnectTimeout 12
    ServerAliveInterval 15
    ServerAliveCountMax 4
"@ | Set-Content -LiteralPath $sshConfig -Encoding ascii

$remoteDir = $null
$deploymentLock = $null
$startedVpn = $false
try {
    Invoke-Native aws @('--version') | Out-Host
    $managementScript = Join-Path $repo 'scripts/deploy-management.sh'
    if ($BootstrapSoar -and $NetworkOnly) { throw 'Select only one service mode.' }
    $rolloutMode = if ($NetworkOnly) { 'network' } elseif ($BootstrapSoar) { 'bootstrap-soar' } else { 'deploy' }
    $machine = (Invoke-Native ssh @('-F', $sshConfig, 'cs2-management', 'sha256sum /etc/machine-id')).Trim().Split(' ')[0]
    if ($machine -cne $local.management.machine_id_sha256) { throw 'Management machine identity mismatch.' }
    if ($Preflight) { Write-Host 'Pinned Management SSH preflight passed.'; return }

    if (!$env:AWS_ACCESS_KEY_ID -or !$env:AWS_SECRET_ACCESS_KEY -or !$env:AWS_SESSION_TOKEN) {
        throw 'The OIDC action did not provide temporary credentials.'
    }
    $caller = Invoke-Native aws @('sts', 'get-caller-identity', '--region', $region, '--output', 'json') | ConvertFrom-Json
    $roleName = [regex]::Escape(($role -split '/')[-1])
    if ($caller.Account -cne $account -or $caller.Arn -cnotmatch "^arn:aws:sts::${account}:assumed-role/$roleName/cs2-[0-9]+-[0-9]+$") {
        throw 'STS caller is outside the expected Sandbox deployment role.'
    }

    try {
        $deploymentLock = [IO.File]::Open((Join-Path $root 'deployment.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
    } catch [IO.IOException] {
        throw 'The persistent CS2 deployment lock is unavailable.'
    }
    & (Join-Path $PSScriptRoot 'check-plan.ps1') -StatePath $state
    $outputs = (Get-Content -Encoding UTF8 -Raw -LiteralPath $state | ConvertFrom-Cs2Json -AsHashtable)['outputs']
    if (!$NetworkOnly) {
        $notificationTopic = if ($outputs.Contains('notification_topic_arn')) { $outputs['notification_topic_arn']['value'] }
        if ($notificationTopic -cne "arn:aws:sns:${region}:${account}:innovatech-cs2-soar-notifications") {
            throw 'Deploy the reviewed SNS Terraform changes before running the service stages.'
        }
        if (!$BootstrapSoar) {
            $subscriptions = (Invoke-Native aws @('sns','list-subscriptions-by-topic','--region',$region,
                '--topic-arn',$notificationTopic,'--output','json') | ConvertFrom-Cs2Json -AsHashtable)['Subscriptions']
            if ($subscriptions.Count -ne 1 -or $subscriptions[0]['Protocol'] -cne 'email' -or
                $subscriptions[0]['Endpoint'] -cne 'dashnotcrash@gmail.com' -or $subscriptions[0]['Owner'] -cne $account) {
                throw 'Expected exactly the Terraform-managed email subscription on the CS2 SNS topic.'
            }
            if ($subscriptions[0]['SubscriptionArn'] -cnotmatch ('^' + [regex]::Escape($notificationTopic) + ':[0-9a-f-]{36}$')) {
                throw 'Confirm the SNS email subscription before running the services stage.'
            }
        }
    }
    $cloudKeys = (Invoke-Native aws @('ec2','describe-key-pairs','--region',$region,
        '--key-names','innovatech-cs2-ssh','--include-public-key','--output','json') |
        ConvertFrom-Cs2Json -AsHashtable)['KeyPairs']
    $original = (Invoke-Native ssh-keygen @('-y','-P','','-f',$cloudKey)).Trim()
    if ($cloudKeys.Count -ne 1 -or
        (($cloudKeys[0].PublicKey.Trim() -split '\s+')[0..1] -join ' ') -cne (($original -split '\s+')[0..1] -join ' ')) {
        throw 'The original runner EC2 private key differs from the active EC2 key.'
    }

    $instances = @{}
    foreach ($hostName in 'gateway', 'monitoring', 'soar') {
        $id = $outputs.instance_ids.value[$hostName]
        if ($id -cnotmatch '^i-[a-f0-9]{8,17}$') { throw "Unexpected instance ID for $hostName." }
        $instances[$hostName] = @{id = $id; ip = $outputs.private_ipv4.value[$hostName]}
    }
    $publicIp = $outputs.gateway_public_ip.value
    foreach ($hostName in $instances.Keys) {
        $instance = $instances[$hostName]
        $description = Invoke-Native aws @('ec2','describe-instances','--region',$region,'--instance-ids',
            $instance.id,'--query','Reservations[0].Instances[0]','--output','json') | ConvertFrom-Cs2Json -AsHashtable
        if ($description.InstanceId -cne $instance.id -or $description.PrivateIpAddress -cne $instance.ip -or
            -not ($description.Tags | Where-Object { $_.Key -ceq 'Project' -and $_.Value -ceq 'innovatech-cs2' }) -or
            ($hostName -eq 'gateway' -and $description['PublicIpAddress'] -cne $publicIp) -or
            ($hostName -ne 'gateway' -and $description['PublicIpAddress'])) {
            throw "EC2 identity or network scope check failed for $hostName."
        }
        for ($attempt = 1; $attempt -le 20; $attempt++) {
            foreach ($consoleMode in '--latest', '--no-latest') {
                $console = Invoke-Native aws @('ec2','get-console-output',$consoleMode,'--region',$region,
                    '--instance-id',$instance.id,'--output','json') | ConvertFrom-Cs2Json -AsHashtable
                $log = [string]$console['Output']
                try {
                    $log = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($log))
                } catch [FormatException] {}
                $blocks = [regex]::Matches($log, '(?s)BEGIN SSH HOST KEY FINGERPRINTS.*?END SSH HOST KEY FINGERPRINTS')
                if ($blocks.Count) {
                    $instance.fingerprints = @([regex]::Matches($blocks[($blocks.Count - 1)].Value, 'SHA256:[A-Za-z0-9+/]{43}') |
                        ForEach-Object Value | Select-Object -Unique)
                    if ($instance.fingerprints.Count) {
                        Write-Host "EC2 fingerprint evidence verified: $hostName ($consoleMode)"
                        break
                    }
                }
            }
            if ($instance.ContainsKey('fingerprints') -and $instance.fingerprints.Count) { break }
            if ($attempt -lt 20) { Start-Sleep -Seconds 15 }
        }
        if (!$instance.ContainsKey('fingerprints') -or !$instance.fingerprints.Count) {
            throw "No verified EC2 SSH fingerprints available for $hostName."
        }
    }

    $archive = Join-Path $runDir 'release.tar.gz'
    $manifest = Join-Path $runDir 'ec2.json'
    Invoke-Native git @('-C',$repo,'archive','--format=tar.gz',"--output=$archive",$commit,
        'ansible','dns','monitoring','shuffle','wireguard','tests/e2e/private-health.sh','tests/e2e/network/configure-vpn.py','scripts/deploy-management.sh','scripts/prepare-management.sh')
    $manifestData = @{gateway_public_ip = $publicIp; hosts = $instances}
    if (!$NetworkOnly) {
        $manifestData['notification_topic_arn'] = $notificationTopic
    }
    $manifestJson = $manifestData | ConvertTo-Json -Depth 8
    [IO.File]::WriteAllText($manifest, $manifestJson, [Text.UTF8Encoding]::new($false))
    $remoteDir = (Invoke-Native ssh @('-F',$sshConfig,'cs2-management','mktemp -d /tmp/innovatech-cs2.XXXXXXXXXX')).Trim()
    if ($remoteDir -cnotmatch '^/tmp/innovatech-cs2\.[A-Za-z0-9]{10}$') { throw 'Unexpected Management staging path.' }
    Invoke-Native scp @('-F',$sshConfig,$archive,$manifest,"cs2-management:${remoteDir}/")
    Invoke-Native ssh @('-F',$sshConfig,'cs2-management',"cd $remoteDir && tar -xzf release.tar.gz && bash scripts/prepare-management.sh")
    $cloudKnown = Join-Path $runDir 'cloud-known-hosts'
    New-Item -ItemType File -Path $cloudKnown | Out-Null
    function Add-VerifiedPin([string]$endpoint, [string[]]$pins, [string[]]$lines) {
        $count = 0
        foreach ($line in $lines) {
            $parts = $line.Trim() -split '\s+'
            if ($parts.Count -ne 3 -or $parts[0] -cne $endpoint -or $parts[1] -cnotmatch '^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256)$') { continue }
            try {
                $hash = 'SHA256:' + [Convert]::ToBase64String((Get-Cs2Sha256 -Bytes ([Convert]::FromBase64String($parts[2])))).TrimEnd('=')
            } catch { continue }
            if ($hash -cin $pins) { Add-Content -LiteralPath $cloudKnown -Value $line -Encoding ascii; $count++ }
        }
        if (!$count) { throw "No trusted host key matched $endpoint." }
    }
    $publicScan = @(Invoke-Native ssh @('-F',$sshConfig,'cs2-management',
        "ssh-keyscan -T 8 -t ed25519,ecdsa,rsa $publicIp 2>/dev/null"))
    Add-VerifiedPin $publicIp $instances.gateway.fingerprints $publicScan
    $cloudIdentity = $cloudKey.Replace('\','/')
    $cloudPins = $cloudKnown.Replace('\','/')
    $jumpConfig = $sshConfig.Replace('\','/')
    @"
Host cs2-gateway cs2-monitoring cs2-soar
    User ubuntu
    IdentityFile "$cloudIdentity"
    UserKnownHostsFile "$cloudPins"
    GlobalKnownHostsFile none
    StrictHostKeyChecking yes
    UpdateHostKeys no
    BatchMode yes
    IdentitiesOnly yes
    IdentityAgent none
    ForwardAgent no
    ConnectTimeout 12
    ServerAliveInterval 15
    ServerAliveCountMax 4
Host cs2-gateway
    HostName $publicIp
Host cs2-monitoring
    HostName 10.72.10.10
    ProxyCommand ssh.exe -F "$jumpConfig" -W %h:%p cs2-management
Host cs2-soar
    HostName 10.72.20.10
    ProxyCommand ssh.exe -F "$jumpConfig" -W %h:%p cs2-management
"@ | Add-Content -LiteralPath $sshConfig -Encoding ascii
    $peerResult = @(Invoke-Native ssh @('-F',$sshConfig,'cs2-management',"cd $remoteDir && bash scripts/deploy-management.sh prepare-peer"))
    if ($peerResult.Count -ne 2 -or $peerResult[0] -cnotmatch '^ssh-ed25519 [A-Za-z0-9+/]+={0,2}$' -or $peerResult[1] -cne $peerList[0]) {
        throw 'Management deployment identity or WireGuard peer mismatch.'
    }
    $managementPublic = $peerResult[0]
    # Install only the new public key on the existing, authenticated EC2 hosts.
    $enroll = @'
import os, sys
from pathlib import Path
key = sys.argv[1]
p = Path.home()/'.ssh'/'authorized_keys'
if p.is_symlink() or not p.is_file() or p.stat().st_uid != os.getuid() or p.stat().st_mode & 0o077:
    raise SystemExit('Unexpected authorized_keys ownership or permissions')
if not any(key in line for line in p.read_text().splitlines()):
    with p.open('a') as f: f.write('\nfrom="10.73.0.4",no-agent-forwarding,no-port-forwarding,no-X11-forwarding '+key+' cs2-management-deployment\n')
'@
    $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($enroll))
    $enrollCommand = "printf %s '$encoded' | base64 -d | python3 - '$managementPublic'"
    Invoke-Native ssh @('-F',$sshConfig,'cs2-gateway',$enrollCommand)
    $bootstrap = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((Get-Content -Encoding UTF8 -LiteralPath $managementScript -Raw).Replace("`r`n","`n")))
    # The remote script receives public keys only; the server generates and retains its own private key.
    $gatewayPeer = (Invoke-Native ssh @('-F',$sshConfig,'cs2-gateway',
        "printf %s '$bootstrap' | base64 -d | sudo -n bash -s -- gateway-bootstrap $($peerList -join ' ')") | Select-Object -Last 1).Trim()
    if ($gatewayPeer -cnotmatch '^[A-Za-z0-9+/]{43}=$') { throw 'Gateway did not return its verified public peer.' }
    Invoke-Native ssh @('-F',$sshConfig,'cs2-management',
        "cd $remoteDir && sudo -n python3 tests/e2e/network/configure-vpn.py --install-local-peer management --gateway-ip $publicIp --gateway-public-key $gatewayPeer --expected-public-key $($peerList[0])")
    $vpnWasActive = (Invoke-Native ssh @('-F',$sshConfig,'cs2-management','if systemctl is-active --quiet wg-quick@wg0; then echo yes; else echo no; fi')).Trim()
    if ($vpnWasActive -cne 'yes') {
        $startedVpn = $true
        Invoke-Native ssh @('-F',$sshConfig,'cs2-management','sudo -n systemctl start wg-quick@wg0')
    }
    foreach ($hostName in 'monitoring','soar') {
        $ip = $instances[$hostName].ip
        $route = (Invoke-Native ssh @('-F',$sshConfig,'cs2-management',"ip -j route get $ip")) -join "`n" | ConvertFrom-Json
        if (@($route).Count -ne 1 -or $route.dev -cne 'wg0' -or $route.prefsrc -cne '10.73.0.4') { throw "Unexpected private route to $hostName." }
        $pinned = $false
        for ($attempt=1; $attempt -le 4; $attempt++) {
            $scan = @(& ssh -F $sshConfig cs2-management "ssh-keyscan -T 8 -t ed25519,ecdsa,rsa $ip 2>/dev/null")
            if ($LASTEXITCODE -eq 0) {
                try { Add-VerifiedPin $ip $instances[$hostName].fingerprints $scan; $pinned=$true; break }
                catch { if ($attempt -eq 4) { throw } }
            }
            Start-Sleep -Seconds 3
        }
        if (!$pinned) { throw "Could not authenticate $hostName through Management VPN." }
        Invoke-Native ssh @('-F',$sshConfig,"cs2-$hostName",$enrollCommand)
    }
    Invoke-Native ssh @('-F',$sshConfig,'cs2-management',"cd $remoteDir && bash scripts/deploy-management.sh $rolloutMode")
    $api = [uri]$outputs.test_api_url.value
    if ($api.Scheme -cne 'https' -or $api.Host -cnotmatch "^[a-z0-9]+\.execute-api\.$([regex]::Escape($region))\.amazonaws\.com$" -or
        $api.AbsolutePath.TrimEnd('/') -cne '/cs2') { throw 'Unexpected Mock API endpoint.' }
    $response = Invoke-Cs2RestMethod -Uri ($api.AbsoluteUri.TrimEnd('/') + '/') -TimeoutSec 30
    if ($response.service -cne 'innovatech-cs2' -or $response.status -cne 'ok') { throw 'Unexpected Mock API response.' }
    Write-Host 'CS2 cloud services and deployment checks completed.'
} finally {
    $cleanupError = $false
    if ($startedVpn) {
        & ssh -F $sshConfig cs2-management 'sudo -n systemctl stop wg-quick@wg0'
        if ($LASTEXITCODE) { $cleanupError = $true }
    }
    if ($remoteDir -cmatch '^/tmp/innovatech-cs2\.[A-Za-z0-9]{10}$') {
        & ssh -F $sshConfig cs2-management "rm -rf -- $remoteDir"
        if ($LASTEXITCODE) { Write-Warning 'Could not remove the Management release staging directory.' }
    }
    if ($deploymentLock) { $deploymentLock.Dispose() }
    Remove-Item -LiteralPath $runDir -Recurse -Force
    if ($cleanupError) { throw 'Management VPN cleanup failed.' }
}
