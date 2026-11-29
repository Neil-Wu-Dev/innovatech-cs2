#Requires -Version 7.3
[CmdletBinding()]
param([switch]$Preflight)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

function Invoke-Checked([string]$Command, [string[]]$Arguments) {
    $input | & $Command @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Command exited with code $LASTEXITCODE." }
}

function Get-RequiredSetting([string]$Name, [string]$Pattern) {
    $value = [Environment]::GetEnvironmentVariable($Name)
    if (!$value -or $value -cnotmatch $Pattern) { throw "Missing or invalid $Name." }
    $value
}

if (!$IsWindows -or [Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne 'X64') {
    throw 'The CS2 deployment requires Windows x64.'
}
if ($env:RUNNER_NAME -cne 'innovatech-cs2-runner') {
    throw 'The selected runner is not innovatech-cs2-runner.'
}
foreach ($name in 'terraform', 'aws', 'python', 'git', 'ssh', 'scp') {
    Get-Command $name -ErrorAction Stop | Out-Null
}
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$account = Get-RequiredSetting CS2_AWS_ACCOUNT '^228755392058$'
$region = Get-RequiredSetting CS2_AWS_REGION '^eu-west-1$'
$role = Get-RequiredSetting CS2_ROLE_ARN '^arn:aws:iam::228755392058:role/innovatech-cs2-github-deploy$'
$management = Get-RequiredSetting CS2_MANAGEMENT_HOST '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$'
$managementUser = Get-RequiredSetting CS2_MANAGEMENT_USER '^[a-z_][a-z0-9_-]*$'
$root = [IO.Path]::GetFullPath((Get-RequiredSetting CS2_DEPLOY_ROOT '^[A-Za-z]:[\\/][^"\r\n]+$'))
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
$varsFile = Join-Path $root 'sandbox.tfvars'
$identity = Join-Path $root 'management-ssh.key'
$knownHosts = Join-Path $root 'management-known-hosts'
$tfDir = Join-Path $repo 'terraform/environments/sandbox'
foreach ($file in @($varsFile, $identity, $knownHosts, $state, $binding)) {
    if (Test-Path -LiteralPath $file) {
        $item = Get-Item -LiteralPath $file -Force
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Expected a regular deployment file: $file"
        }
    } elseif ($file -notin @($state, $binding)) {
        throw "Missing deployment input: $file"
    }
}
foreach ($alternate in 'terraform.tfstate', 'innovatech-cs2.tfstate', 'terraform.tfstate.d') {
    if (Test-Path -LiteralPath (Join-Path $tfDir $alternate)) {
        throw 'State was found in the checkout. Resolve state ownership before deploying.'
    }
}
if (Test-Path -LiteralPath $binding) {
    $target = Get-Content -Raw -LiteralPath $binding | ConvertFrom-Json
    if ($target.account -cne $account -or $target.region -cne $region) {
        throw 'The persistent CS2 state directory is bound to another AWS account or region.'
    }
}
if (!(Test-Path -LiteralPath $state) -and
    ($env:CS2_INIT_STATE -ne 'true' -or (Test-Path -LiteralPath $binding) -or
     (Test-Path -LiteralPath "$state.backup"))) {
    throw 'CS2 state is missing. Recover existing state or explicitly authorize a first deployment.'
}
$commit = Get-RequiredSetting GITHUB_SHA '^[0-9a-f]{40}$'
if ((Invoke-Checked git @('-C', $repo, 'rev-parse', 'HEAD')).Trim() -cne $commit) {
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
    IdentityFile "$identityPath"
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
try {
    $tools = Invoke-Checked terraform @('version', '-json') | ConvertFrom-Json
    if ($tools.terraform_version -notmatch '^1\.(?:1[0-9]|[2-9][0-9])\.') { throw 'Terraform 1.10 or newer within v1 is required.' }
    Invoke-Checked aws @('--version') | Out-Host
    Invoke-Checked python @('--version') | Out-Host
    $managementScript = Join-Path $repo 'scripts/deploy-management.sh'
    $publicKey = (Get-Content -Raw -LiteralPath $managementScript |
        Invoke-Checked ssh @('-F', $sshConfig, 'cs2-management', 'bash -s -- preflight') |
        Select-Object -Last 1)
    if ($publicKey -cnotmatch '^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256) [A-Za-z0-9+/]+={0,2}$') {
        throw 'Management VM did not return the CS2 EC2 SSH public key.'
    }
    if ($Preflight) { Write-Host 'Windows and Management VM preflight passed.'; return }

    if (!$env:AWS_ACCESS_KEY_ID -or !$env:AWS_SECRET_ACCESS_KEY -or !$env:AWS_SESSION_TOKEN) {
        throw 'The OIDC action did not provide temporary credentials.'
    }
    $caller = Invoke-Checked aws @('sts', 'get-caller-identity', '--region', $region, '--output', 'json') | ConvertFrom-Json
    $roleName = [regex]::Escape(($role -split '/')[-1])
    if ($caller.Account -cne $account -or $caller.Arn -cnotmatch "^arn:aws:sts::${account}:assumed-role/$roleName/cs2-[0-9]+-[0-9]+$") {
        throw 'STS caller is outside the expected Sandbox deployment role.'
    }

    try {
        $deploymentLock = [IO.File]::Open((Join-Path $root 'deployment.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
    } catch [IO.IOException] {
        throw 'The persistent CS2 deployment lock is unavailable.'
    }
    # Run-local Terraform metadata prevents a previous checkout from selecting the backend.
    $env:TF_DATA_DIR = Join-Path $runDir 'terraform'
    $env:TF_WORKSPACE = 'default'
    foreach ($entry in Get-ChildItem Env:TF_CLI_ARGS*) { Remove-Item -LiteralPath "Env:$($entry.Name)" }
    $env:PYTHONUTF8 = '1'
    $guard = Join-Path $repo 'scripts/check-plan.py'
    if (Test-Path -LiteralPath $state) {
        Invoke-Checked python @($guard, $account, $region, '--state', $state)
    }
    $tf = @("-chdir=$tfDir")
    Invoke-Checked terraform ($tf + @('init', '-input=false', '-reconfigure', '-lockfile=readonly', "-backend-config=path=$($state.Replace('\','/'))"))
    Invoke-Checked terraform ($tf + @('validate', '-no-color'))
    $plan = Join-Path $runDir 'cs2.tfplan'
    Invoke-Checked terraform ($tf + @('plan', '-input=false', '-no-color', '-lock-timeout=2m',
        "-var-file=$varsFile", "-var=aws_account_id=$account", "-var=aws_region=$region",
        "-var=ssh_public_key=$publicKey", "-out=$plan")) | Out-Host
    $planJson = Invoke-Checked terraform ($tf + @('show', '-json', $plan))
    $planJson | Invoke-Checked python @($guard, $account, $region)
    if (!(Test-Path -LiteralPath $binding)) {
        @{account = $account; region = $region} | ConvertTo-Json |
            Set-Content -LiteralPath $binding -Encoding ascii
    }
    Invoke-Checked terraform ($tf + @('apply', '-input=false', '-no-color', '-lock-timeout=2m', $plan))
    $outputs = Invoke-Checked terraform ($tf + @('output', '-json')) | ConvertFrom-Json -AsHashtable
    $instances = @{}
    foreach ($hostName in 'gateway', 'monitoring', 'soar') {
        $id = $outputs.instance_ids.value[$hostName]
        if ($id -cnotmatch '^i-[a-f0-9]{8,17}$') { throw "Unexpected instance ID for $hostName." }
        $instances[$hostName] = @{id = $id; ip = $outputs.private_ipv4.value[$hostName]}
    }
    $publicIp = $outputs.gateway_public_ip.value
    foreach ($hostName in $instances.Keys) {
        $instance = $instances[$hostName]
        $description = Invoke-Checked aws @('ec2','describe-instances','--region',$region,'--instance-ids',
            $instance.id,'--query','Reservations[0].Instances[0]','--output','json') | ConvertFrom-Json -AsHashtable
        if ($description.InstanceId -cne $instance.id -or $description.PrivateIpAddress -cne $instance.ip -or
            -not ($description.Tags | Where-Object { $_.Key -ceq 'Project' -and $_.Value -ceq 'innovatech-cs2' }) -or
            ($hostName -eq 'gateway' -and $description['PublicIpAddress'] -cne $publicIp) -or
            ($hostName -ne 'gateway' -and $description['PublicIpAddress'])) {
            throw "EC2 identity or network scope check failed for $hostName."
        }
        for ($attempt = 1; $attempt -le 20; $attempt++) {
            $console = Invoke-Checked aws @('ec2','get-console-output','--latest','--region',$region,
                '--instance-id',$instance.id,'--output','json') | ConvertFrom-Json -AsHashtable
            $log = [string]$console['Output']
            try { $log = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($log)) } catch [FormatException] {}
            $blocks = [regex]::Matches($log, '(?s)BEGIN SSH HOST KEY FINGERPRINTS.*?END SSH HOST KEY FINGERPRINTS')
            if ($blocks.Count) {
                $instance.fingerprints = @([regex]::Matches($blocks[-1].Value, 'SHA256:[A-Za-z0-9+/]{43}') |
                    ForEach-Object Value | Select-Object -Unique)
                if ($instance.fingerprints.Count) { break }
            }
            Start-Sleep -Seconds 15
        }
        if (!$instance.ContainsKey('fingerprints') -or !$instance.fingerprints.Count) {
            throw "No verified EC2 SSH fingerprints available for $hostName."
        }
    }

    $archive = Join-Path $runDir 'release.tar.gz'
    $manifest = Join-Path $runDir 'ec2.json'
    Invoke-Checked git @('-C',$repo,'archive','--format=tar.gz',"--output=$archive",$commit,
        'ansible','dns','monitoring','shuffle','tests/e2e/private-health.sh','scripts/deploy-management.sh')
    @{gateway_public_ip = $publicIp; hosts = $instances} | ConvertTo-Json -Depth 8 |
        Set-Content -LiteralPath $manifest -Encoding utf8NoBOM
    $remoteDir = (Invoke-Checked ssh @('-F',$sshConfig,'cs2-management','mktemp -d /tmp/innovatech-cs2.XXXXXXXXXX')).Trim()
    if ($remoteDir -cnotmatch '^/tmp/innovatech-cs2\.[A-Za-z0-9]{10}$') { throw 'Unexpected Management staging path.' }
    Invoke-Checked scp @('-F',$sshConfig,$archive,$manifest,"cs2-management:${remoteDir}/")
    Invoke-Checked ssh @('-F',$sshConfig,'cs2-management',
        "cd $remoteDir && tar -xzf release.tar.gz && bash scripts/deploy-management.sh deploy")
    $api = [uri]$outputs.test_api_url.value
    if ($api.Scheme -cne 'https' -or $api.Host -cnotmatch "^[a-z0-9]+\.execute-api\.$([regex]::Escape($region))\.amazonaws\.com$" -or
        $api.AbsolutePath.TrimEnd('/') -cne '/cs2') { throw 'Unexpected Mock API endpoint.' }
    $response = Invoke-RestMethod -Uri ($api.AbsoluteUri.TrimEnd('/') + '/') -TimeoutSec 30
    if ($response.service -cne 'innovatech-cs2' -or $response.status -cne 'ok') { throw 'Unexpected Mock API response.' }
    Write-Host 'CS2 infrastructure, cloud services, and deployment checks completed.'
} finally {
    if ($remoteDir -cmatch '^/tmp/innovatech-cs2\.[A-Za-z0-9]{10}$') {
        & ssh -F $sshConfig cs2-management "rm -rf -- $remoteDir"
        if ($LASTEXITCODE) { Write-Warning 'Could not remove the Management release staging directory.' }
    }
    if ($deploymentLock) { $deploymentLock.Dispose() }
    Remove-Item -LiteralPath $runDir -Recurse -Force
}
