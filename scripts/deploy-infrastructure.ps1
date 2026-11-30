#Requires -Version 7.3
[CmdletBinding()]
param([switch]$Preflight)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

function Invoke-Native([string]$Name, [string[]]$Arguments) {
    $input | & $Name @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Name failed (exit code $LASTEXITCODE)." }
}
function Require-Env([string]$Name, [string]$Pattern) {
    $value = [Environment]::GetEnvironmentVariable($Name)
    if (!$value -or $value -cnotmatch $Pattern) { throw "Missing or invalid $Name." }
    return $value
}
if (!$IsWindows -or [Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne 'X64') {
    throw 'The infrastructure deployment requires Windows x64.'
}
if ($env:RUNNER_NAME -cne 'innovatech-cs2-runner') {
    throw 'This is not the authorized CS2 Windows runner.'
}
foreach ($tool in @('terraform','aws','git','ssh-keygen')) {
    Get-Command $tool -ErrorAction Stop | Out-Null
}
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$account = Require-Env 'CS2_AWS_ACCOUNT' '^228755392058$'
$region = Require-Env 'CS2_AWS_REGION' '^eu-west-1$'
$null = Require-Env 'CS2_ROLE_ARN' '^arn:aws:iam::228755392058:role/innovatech-cs2-github-deploy$'
if ($Preflight) {
    Write-Host 'CS2 Windows runner infrastructure preflight passed.'
    return
}
if (!$env:AWS_ACCESS_KEY_ID -or !$env:AWS_SECRET_ACCESS_KEY -or !$env:AWS_SESSION_TOKEN) {
    throw 'OIDC temporary AWS credentials are missing.'
}
$identity = Invoke-Native 'aws' @('sts','get-caller-identity','--region',$region,'--output','json') |
    ConvertFrom-Json
if ($identity.Account -cne $account -or
    $identity.Arn -cnotmatch '^arn:aws:sts::228755392058:assumed-role/innovatech-cs2-github-deploy/cs2-[0-9]+-[0-9]+$') {
    throw 'Unexpected AWS account or deployment role. Refusing to deploy.'
}
$expectedSha = Require-Env 'GITHUB_SHA' '^[0-9a-f]{40}$'
if ((Invoke-Native 'git' @('-C',$repo,'rev-parse','HEAD')).Trim() -cne $expectedSha) {
    throw 'Checked-out commit does not match the GitHub deployment commit.'
}
& aws ec2 describe-tags --region $region --no-paginate --output json --filters `
    'Name=resource-type,Values=instance' 'Name=key,Values=Project' 'Name=value,Values=innovatech-cs2' | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "EC2 DescribeTags preflight failed for $($identity.Arn). Terraform was not started."
}
$root = if ($env:CS2_DEPLOY_ROOT) { $env:CS2_DEPLOY_ROOT } else { 'D:\CS2Deployment' }
if ($root -cnotmatch '^[A-Za-z]:[\\/][^"\r\n]+$') { throw 'Invalid persistent state directory.' }
$root = [IO.Path]::GetFullPath($root)
$repoAbs = [IO.Path]::GetFullPath($repo).TrimEnd('\')
$temp = [IO.Path]::GetFullPath((Require-Env 'RUNNER_TEMP' '^[A-Za-z]:[\\/][^"\r\n]+$')).TrimEnd('\')
if ($root.StartsWith($repoAbs + '\', 'OrdinalIgnoreCase') -or
    $root.StartsWith($temp + '\', 'OrdinalIgnoreCase')) {
    throw 'Persistent state must stay outside repository and temporary runner folders.'
}
if ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($root)).DriveType -ne 'Fixed') {
    throw 'Persistent state must be on a fixed local disk.'
}
New-Item -ItemType Directory -Force -Path $root | Out-Null
$root = (Resolve-Path -LiteralPath $root).Path
if ((Get-Item -LiteralPath $root).Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw 'Persistent state directory must not be a symlink.'
}
$state = Join-Path $root 'innovatech-cs2.tfstate'
$binding = Join-Path $root 'sandbox-target.json'
$vars = Join-Path $root 'sandbox.tfvars'
$key = Join-Path $root 'cs2-ec2-admin'
$publicKeyFile = "$key.pub"
$tfDir = Join-Path $repo 'terraform/environments/sandbox'
$recover = $env:CS2_RECOVER_TAINTED_STATE -ceq 'true'
foreach ($path in @($state,$binding,$vars,$key,$publicKeyFile)) {
    if ((Test-Path -LiteralPath $path) -and (Get-Item -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Symlinked deployment input refused: $path"
    }
}
foreach ($unexpected in @('terraform.tfstate','innovatech-cs2.tfstate','terraform.tfstate.d')) {
    if (Test-Path -LiteralPath (Join-Path $tfDir $unexpected)) {
        throw 'Existing state inside the checkout must be reconciled before deployment.'
    }
}
if (Test-Path -LiteralPath $binding) {
    $target = Get-Content -Raw -LiteralPath $binding | ConvertFrom-Json
    if ($target.account -cne $account -or $target.region -cne $region) {
        throw 'Existing state directory belongs to a different account or region.'
    }
}
if ($recover) {
    if ($env:CS2_INIT_STATE -ceq 'true') { throw 'Recovery cannot initialize new state.' }
    foreach ($path in @($state,$binding,$vars,$key,$publicKeyFile)) {
        if (!(Test-Path -LiteralPath $path -PathType Leaf)) { throw "Recovery requires existing deployment input: $path" }
    }
}
if (!(Test-Path -LiteralPath $state) -and
    ($env:CS2_INIT_STATE -cne 'true' -or (Test-Path -LiteralPath $binding) -or
     (Test-Path -LiteralPath "$state.backup"))) {
    throw 'No existing CS2 state: authorize initialize_state for the first deployment only.'
}
if (!(Test-Path -LiteralPath $key) -or !(Test-Path -LiteralPath $publicKeyFile)) {
    if ((Test-Path -LiteralPath $key) -or (Test-Path -LiteralPath $publicKeyFile)) {
        throw 'Incomplete existing CS2 SSH key pair; refusing to replace it.'
    }
    Invoke-Native 'ssh-keygen' @('-q','-t','ed25519','-f',$key,'-N','') | Out-Null
}
$publicKey = (Get-Content -Raw -LiteralPath $publicKeyFile).Trim()
if ($publicKey -cnotmatch '^ssh-ed25519 [A-Za-z0-9+/]+={0,2}( .*)?$') {
    throw 'CS2 SSH public key is invalid.'
}
if (!(Test-Path -LiteralPath $vars)) {
    $publicIp = ([string](Invoke-RestMethod -Uri 'https://checkip.amazonaws.com' -TimeoutSec 20)).Trim()
    $parsedIp = $null
    if (![Net.IPAddress]::TryParse($publicIp, [ref]$parsedIp) -or
        $parsedIp.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or
        $publicIp -in @('0.0.0.0','127.0.0.1')) {
        throw 'Could not determine a valid public IPv4 address for restricted SSH access.'
    }
    @"
availability_zone = "eu-west-1a"
admin_ipv4_cidr = "$publicIp/32"
vpn_client_ipv4_cidrs = ["$publicIp/32"]
"@ | Set-Content -LiteralPath $vars -Encoding ascii
}
$lock = $null
$runDir = $null
try {
    try { $lock = [IO.File]::Open((Join-Path $root 'deployment.lock'),'OpenOrCreate','ReadWrite','None') }
    catch [IO.IOException] { throw 'An existing CS2 deployment holds the state lock.' }
    $runDir = Join-Path $temp ('cs2-infra-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $runDir | Out-Null
    $env:TF_DATA_DIR = Join-Path $runDir 'terraform'
    $env:TF_WORKSPACE = 'default'
    foreach ($item in @(Get-ChildItem Env:TF_CLI_ARGS*)) { Remove-Item -LiteralPath "Env:$($item.Name)" }
    $guard = Join-Path $PSScriptRoot 'check-plan.ps1'
    if (Test-Path -LiteralPath $state) {
        & $guard -StatePath $state
    }
    $tf = @("-chdir=$tfDir")
    $initArgs = $tf + @('init','-input=false','-reconfigure','-lockfile=readonly')
    $backendArg = "-backend-config=path=$($state.Replace('\','/'))"
    Invoke-Native 'terraform' ($initArgs + $backendArg) | Out-Host
    Invoke-Native 'terraform' ($tf + @('validate','-no-color')) | Out-Host
    $planArgs = $tf + @('plan','-input=false','-no-color','-lock-timeout=2m',
        "-var-file=$vars","-var=aws_account_id=$account","-var=aws_region=$region",
        "-var=ssh_public_key=$publicKey")
    if ($recover) {
        . (Join-Path $PSScriptRoot 'recover-infrastructure-state.ps1')
        $recovery = Repair-Cs2State $state $runDir $region $tf $initArgs $planArgs $backendArg
        & $guard -StatePath $state
    }
    $plan = Join-Path $runDir 'checked.tfplan'
    Invoke-Native 'terraform' ($planArgs + "-out=$plan") | Out-Host
    $planJson = Invoke-Native 'terraform' ($tf + @('show','-json',$plan))
    $planJson = $planJson -join "`n"
    $allowCleanup = $false
    if ($recover) {
        $allowCleanup = Assert-Cs2RecoveryPlan ($planJson | ConvertFrom-Json -AsHashtable) $recovery $region
    }
    & $guard -Account $account -Region $region -PlanJson $planJson -AllowVerifiedOldApiCleanup:$allowCleanup
    if (!(Test-Path -LiteralPath $binding)) {
        @{ account=$account; region=$region } | ConvertTo-Json |
            Set-Content -LiteralPath $binding -Encoding ascii
    }
    Invoke-Native 'terraform' ($tf + @('apply','-input=false','-no-color','-lock-timeout=2m',$plan)) | Out-Host
    if ($allowCleanup) { Assert-Cs2OldApiDeploymentRemoved $region }
    $outputs = Invoke-Native 'terraform' ($tf + @('output','-json')) | ConvertFrom-Json -AsHashtable
    foreach ($hostName in @('gateway','monitoring','soar')) {
        $instanceId = $outputs.instance_ids.value[$hostName]
        if ($instanceId -cnotmatch '^i-[a-f0-9]{8,17}$') { throw "Invalid CS2 $hostName instance ID." }
        $desc = Invoke-Native 'aws' @('ec2','describe-instances','--region',$region,
            '--instance-ids',$instanceId,'--query','Reservations[0].Instances[0]','--output','json') |
            ConvertFrom-Json
        if ($desc.InstanceId -cne $instanceId -or
            !($desc.Tags | Where-Object { $_.Key -ceq 'Project' -and $_.Value -ceq 'innovatech-cs2' })) {
            throw "Deployed $hostName identity/tag validation failed."
        }
    }
    $api = [uri]$outputs.test_api_url.value
    if ($api.Scheme -cne 'https' -or
        $api.Host -cnotmatch '^[-a-z0-9]+\.execute-api\.eu-west-1\.amazonaws\.com$' -or
        $api.AbsolutePath.TrimEnd('/') -cne '/cs2') {
        throw 'Unexpected CS2 API endpoint.'
    }
    $health = Invoke-RestMethod -Uri ($api.AbsoluteUri.TrimEnd('/') + '/') -TimeoutSec 30
    if ($health.service -cne 'innovatech-cs2' -or $health.status -cne 'ok') {
        throw 'CS2 test API did not return the expected health response.'
    }
    if ($recover) {
        $repeatPlan = Join-Path $runDir 'after-recovery.tfplan'
        Invoke-Native 'terraform' ($planArgs + "-out=$repeatPlan") | Out-Host
        $repeatJson = (Invoke-Native 'terraform' ($tf + @('show','-json',$repeatPlan))) -join "`n"
        & $guard -Account $account -Region $region -PlanJson $repeatJson
        $repeat = $repeatJson | ConvertFrom-Json -AsHashtable
        $changes = @($repeat['resource_changes'] | Where-Object {
            $_['mode'] -ceq 'managed' -and ($_['change']['actions'].Count -ne 1 -or $_['change']['actions'][0] -cne 'no-op')
        })
        if ($changes) { throw "Recovery Apply completed, but a second full plan still changes: $($changes['address'] -join ', ')." }
        $postApplyState = Get-Content -Raw -LiteralPath $state | ConvertFrom-Json -AsHashtable
        $postApplyResources = @(Get-Cs2RecoveryResources $postApplyState)
        Assert-Cs2GatewayTopology $repeat $postApplyResources
        foreach ($resource in $postApplyResources) {
            $expected = Get-Cs2MatchingPlanChange $repeat $resource
            Assert-Cs2ResourceHealthy $resource $expected $region
        }
        foreach ($address in 'module.network.aws_eip.gateway','module.a1.aws_wafv2_web_acl_association.mock',
            'module.network.aws_route.internet','module.network.aws_route.private["monitoring"]',
            'module.network.aws_route.private["soar"]','module.network.aws_route.vpn["monitoring"]',
            'module.network.aws_route.vpn["soar"]','module.a1.aws_cloudwatch_event_bus.a1',
            'module.a1.aws_cloudwatch_event_rule.sqli','module.a1.aws_cloudwatch_event_target.block',
            'module.a1.aws_scheduler_schedule.reconcile') {
            $verified = @($repeat['resource_changes'] | Where-Object { $_['address'] -ceq $address -and $_['change']['after']['id'] })
            if ($verified.Count -ne 1) { throw "The refreshed plan could not verify $address." }
        }
        Write-Host 'The second full Terraform plan has no managed resource changes.'
    }
    Write-Host 'CS2 AWS infrastructure Apply and Mock API verification PASSED.'
    Write-Host 'On-premises Ansible/monitoring/Shuffle rollout is not part of this infrastructure-only workflow.'
} finally {
    if ($lock) { $lock.Dispose() }
    if ($runDir -and (Test-Path -LiteralPath $runDir)) {
        Remove-Item -LiteralPath $runDir -Recurse -Force
    }
}
