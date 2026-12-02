#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../../scripts/powershell-compat.ps1')
$PSNativeCommandUseErrorActionPreference = $false
$repo = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$work = Join-Path ([IO.Path]::GetTempPath()) ("cs2-test-" + [guid]::NewGuid().ToString('N'))
$root = Join-Path $work 'persistent state'
$env:RUNNER_TEMP = Join-Path $work 'runner work/temp'
$env:CS2_TF_PLUGIN_DIR = Join-Path $work 'provider cache'
$env:RUNNER_NAME = 'innovatech-cs2-runner'
$env:CS2_DEPLOY_ROOT = $root
$env:CS2_AWS_ACCOUNT = '228755392058'
$env:CS2_AWS_REGION = 'eu-west-1'
$env:CS2_ROLE_ARN = 'arn:aws:iam::228755392058:role/innovatech-cs2-github-deploy'
$env:CS2_MANAGEMENT_HOST = '127.0.0.1'
$env:CS2_MANAGEMENT_USER = 'cs2admin'
$env:CS2_MANAGEMENT_PORT = '52221'
$env:CS2_INIT_STATE = 'true'
$env:GITHUB_SHA = '0123456789012345678901234567890123456789'
$env:AWS_ACCESS_KEY_ID = 'fixture'
$env:AWS_SECRET_ACCESS_KEY = 'fixture'
$env:AWS_SESSION_TOKEN = 'fixture'
$global:CS2Test = @{}
$global:CS2Test.trace = [Collections.Generic.List[string]]::new()
$global:CS2Test.reject = $false
$global:CS2Test.wrongAccount = $false
$global:CS2Test.denyDescribeTags = $false
$global:CS2Test.applyFails = $false
$global:CS2Test.plan = $null
$global:CS2Test.hosts = @{ gateway = '10.72.0.10'; monitoring = '10.72.10.10'; soar = '10.72.20.10' }
$global:CS2Test.ids = @{ gateway = 'i-00000000000000001'; monitoring = 'i-00000000000000002'; soar = 'i-00000000000000003' }
$global:CS2Test.public = '198.51.100.20'
$global:CS2Test.topic = 'arn:aws:sns:eu-west-1:228755392058:innovatech-cs2-soar-notifications'
$global:CS2Test.pendingSubscription = $false
$global:CS2Test.pin = [Convert]::ToBase64String((Get-Cs2Sha256 -Bytes ([Convert]::FromBase64String('AAAA')))).TrimEnd('=')

function Test-Path {
    param([string]$LiteralPath, [string]$PathType)
    if ($LiteralPath -cin 'D:\CS2-Script2\vpn-public-keys.json','D:\CS2-Script2\settings.json') { return $true }
    if ($PathType) { return Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath -PathType $PathType }
    Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath
}
function Get-Content {
    param([string]$LiteralPath, [switch]$Raw, [string]$Encoding = 'UTF8')
    switch ($LiteralPath) {
        'D:\CS2-Script2\vpn-public-keys.json' {
            return @{management=('A' * 43 + '='); 'client-1'=('B' * 43 + '='); 'client-2'=('C' * 43 + '=')} | ConvertTo-Json
        }
        'D:\CS2-Script2\settings.json' { return @{management=@{machine_id_sha256=('0' * 64)}} | ConvertTo-Json }
    }
    Microsoft.PowerShell.Management\Get-Content -LiteralPath $LiteralPath -Raw:$Raw
}

function git {
    $global:LASTEXITCODE = 0
    if ($args -contains 'rev-parse') { $env:GITHUB_SHA }
    else { $global:CS2Test.trace.Add('archive') }
}
function aws {
    $global:LASTEXITCODE = 0
    if ($args[0] -eq '--version') { return }
    switch ($args[1]) {
        'get-caller-identity' {
            $global:CS2Test.trace.Add('sts')
            $account = if ($global:CS2Test.wrongAccount) { '999999999999' } else { $env:CS2_AWS_ACCOUNT }
            @{Account=$account; Arn='arn:aws:sts::228755392058:assumed-role/innovatech-cs2-github-deploy/cs2-12-1'} | ConvertTo-Json -Compress
        }
        'describe-instances' {
            $id = $args[5]
            $name = ($global:CS2Test.ids.Keys | Where-Object { $global:CS2Test.ids[$_] -eq $id })
            $instance = @{InstanceId=$id; PrivateIpAddress=$global:CS2Test.hosts[$name]; Tags=@(@{Key='Project';Value='innovatech-cs2'})}
            if ($name -eq 'gateway') { $instance.PublicIpAddress = $global:CS2Test.public }
            $instance | ConvertTo-Json -Depth 4 -Compress
        }
        'list-subscriptions-by-topic' {
            $global:CS2Test.trace.Add('sns-check')
            if ($args -cnotcontains $global:CS2Test.topic) { throw 'Unexpected SNS topic.' }
            $arn = if ($global:CS2Test.pendingSubscription) { 'PendingConfirmation' } else { $global:CS2Test.topic + ':04a42640-c677-4cc7-a482-ddbc34b231ac' }
            @{Subscriptions=@(@{Protocol='email'; Endpoint='dashnotcrash@gmail.com'; Owner='228755392058'; SubscriptionArn=$arn})} | ConvertTo-Json -Depth 4
        }
        'describe-tags' {
            $global:CS2Test.trace.Add('describe-tags')
            if ($args[3] -cne $env:CS2_AWS_REGION -or $args -cnotcontains 'Name=value,Values=innovatech-cs2') {
                throw 'DescribeTags must use the CS2 region and project filter.'
            }
            if ($global:CS2Test.denyDescribeTags) { $global:LASTEXITCODE = 254 }
        }
        'describe-key-pairs' {
            @{KeyPairs=@(@{PublicKey='ssh-ed25519 AAAA'})} | ConvertTo-Json -Depth 4 -Compress
        }
        'get-console-output' {
            if (($args -contains '--latest') -and
                ($args -notcontains $global:CS2Test.ids.gateway)) {
                @{Output=''} | ConvertTo-Json -Compress
                return
            }
            @{Output="BEGIN SSH HOST KEY FINGERPRINTS`n256 SHA256:$($global:CS2Test.pin) (ED25519)`nEND SSH HOST KEY FINGERPRINTS"} |
                ConvertTo-Json -Compress
        }
        default {}
    }
}
function terraform {
    $global:LASTEXITCODE = 0
    if ($args[0] -eq 'version') { '{"terraform_version":"1.14.3"}'; return }
    $command = $args[1]
    $global:CS2Test.trace.Add($command)
    switch ($command) {
        'init' {
            if ($args[-1] -ne ('-backend-config=path=' + ((Join-Path $root 'innovatech-cs2.tfstate').Replace('\','/')))) {
                throw 'State did not use the persistent Windows path.'
            }
        }
        'plan' { $global:CS2Test.plan = ($args | Where-Object { $_ -like '-out=*' }).Substring(5) }
        'show' {
            if ($args[-1] -ne $global:CS2Test.plan) { throw 'The inspected plan was not produced by this run.' }
            $address = if ($global:CS2Test.reject) { 'module.a1.aws_iam_role.cs1' } else { 'module.a1.aws_iam_role.scheduler' }
            @{
                complete = $true
                variables = @{
                    aws_account_id = @{ value = $env:CS2_AWS_ACCOUNT }
                    aws_region = @{ value = $env:CS2_AWS_REGION }
                }
                resource_changes = @(@{
                    address = $address
                    mode = 'managed'
                    provider_name = 'registry.terraform.io/hashicorp/aws'
                    change = @{
                        actions = @('create')
                        after = @{ permissions_boundary = 'arn:aws:iam::228755392058:policy/innovatech-cs2-execution-boundary' }
                    }
                })
            } | ConvertTo-Json -Depth 10 -Compress
        }
        'apply' {
            if ($args[-1] -ne $global:CS2Test.plan) { throw 'The applied plan was not inspected.' }
            if ($global:CS2Test.applyFails) { $global:LASTEXITCODE = 23 }
        }
        'output' {
            @{
                gateway_public_ip=@{value=$global:CS2Test.public}
                private_ipv4=@{value=$global:CS2Test.hosts}
                instance_ids=@{value=$global:CS2Test.ids}
                test_api_url=@{value='https://example.execute-api.eu-west-1.amazonaws.com/cs2'}
            } | ConvertTo-Json -Depth 8 -Compress
        }
    }
}
function python { throw 'Unexpected Python invocation during Windows deployment.' }
function python3 { throw 'Unexpected Python invocation during Windows deployment.' }
function ssh-keygen {
    $global:LASTEXITCODE = 0
    if ($args[0] -eq '-y') { 'ssh-ed25519 AAAA'; return }
    throw 'The existing test SSH key pair must be reused.'
}
function ssh {
    $global:LASTEXITCODE = 0
    switch -Wildcard ($args[-1]) {
        'sha256sum /etc/machine-id' {
            $global:CS2Test.trace.Add('preflight')
            ('0' * 64) + '  /etc/machine-id'
        }
        'mktemp *' { '/tmp/innovatech-cs2.abcdefghij' }
        '*prepare-peer' { 'ssh-ed25519 AAAA'; 'A' * 43 + '=' }
        '*gateway-bootstrap *' { 'D' * 43 + '=' }
        'if systemctl *' { 'no' }
        'ip -j route get *' { '[{"dev":"wg0","prefsrc":"10.73.0.4"}]' }
        'ssh-keyscan *' {
            $endpoint = [regex]::Match($args[-1], '\b(?:\d{1,3}\.){3}\d{1,3}\b').Value
            if ($endpoint -notin @($global:CS2Test.public,
                $global:CS2Test.hosts.monitoring,
                $global:CS2Test.hosts.soar)) {
                throw 'Unexpected SSH scan endpoint.'
            }
            "$endpoint ssh-ed25519 AAAA"
        }
        '*bash scripts/deploy-management.sh deploy' { $global:CS2Test.trace.Add('management-deploy') }
        '*bash scripts/deploy-management.sh network' { $global:CS2Test.trace.Add('management-network') }
        '*bash scripts/deploy-management.sh bootstrap-soar' { $global:CS2Test.trace.Add('management-soar') }
        'rm *' { $global:CS2Test.trace.Add('remote-cleanup') }
    }
}
function ssh-keyscan {
    throw 'Windows ssh-keyscan must never be used for deployment.'
}
function scp { $global:LASTEXITCODE = 0; $global:CS2Test.trace.Add('upload') }
function Invoke-RestMethod {
    param($Uri, $TimeoutSec, [switch]$UseBasicParsing)
    $global:CS2Test.trace.Add('api-check')
    @{service='innovatech-cs2'; status='ok'}
}

function Assert-Trace([string]$Expected) {
    if (($global:CS2Test.trace -join ' ') -cne $Expected) { throw "Unexpected deployment trace: $global:CS2Test.trace" }
    $global:CS2Test.trace.Clear()
}

function Test-Rejected([string]$Message, [string]$Entry = 'deploy.ps1') {
    try { & "$repo/scripts/$Entry" }
    catch { if ($_.Exception.Message -like $Message) { return }; throw }
    throw 'Expected the deployment to stop.'
}

try {
    New-Item -ItemType Directory -Force -Path $root,$env:RUNNER_TEMP,$env:CS2_TF_PLUGIN_DIR | Out-Null
    foreach ($name in 'sandbox.tfvars','management-ssh.key','management-known-hosts','cs2-ec2-admin') {
        New-Item -ItemType File -Path (Join-Path $root $name) | Out-Null
    }
    $env:CS2_INIT_STATE = 'false'
    Test-Rejected '*requires the existing bound*'
    Assert-Trace ''
    $statePath = Join-Path $root 'innovatech-cs2.tfstate'
    @{
        version=4; lineage='fixture'; resources=@()
        outputs=@{
            gateway_public_ip=@{value=$global:CS2Test.public}
            private_ipv4=@{value=$global:CS2Test.hosts}
            instance_ids=@{value=$global:CS2Test.ids}
            notification_topic_arn=@{value=$global:CS2Test.topic}
            test_api_url=@{value='https://example.execute-api.eu-west-1.amazonaws.com/cs2'}
        }
    } | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $statePath
    '{"account":"228755392058","region":"eu-west-1"}' | Set-Content -LiteralPath (Join-Path $root 'sandbox-target.json')
    & "$repo/scripts/deploy.ps1" -Preflight
    Assert-Trace 'preflight'
    & "$repo/scripts/deploy.ps1"
    Assert-Trace 'preflight sts sns-check archive upload management-deploy api-check remote-cleanup'
    $global:CS2Test.pendingSubscription = $true
    try { & "$repo/scripts/deploy.ps1"; throw 'Services accepted an unconfirmed subscription.' }
    catch { if ($_.Exception.Message -notlike '*Confirm the SNS email subscription*') { throw } }
    Assert-Trace 'preflight sts sns-check'
    $global:CS2Test.pendingSubscription = $false
    & "$repo/scripts/deploy.ps1" -NetworkOnly
    Assert-Trace 'preflight sts archive upload management-network api-check remote-cleanup'
    & "$repo/scripts/deploy.ps1" -BootstrapSoar
    Assert-Trace 'preflight sts archive upload management-soar api-check remote-cleanup'

    $entry = "$repo/scripts/deploy-infrastructure.ps1"
    & $entry -Preflight
    Assert-Trace ''
    Set-Content -LiteralPath (Join-Path $root 'cs2-ec2-admin') -Value 'fixture'
    Set-Content -LiteralPath (Join-Path $root 'cs2-ec2-admin.pub') -Value 'ssh-ed25519 AAAA'
    $global:CS2Test.wrongAccount = $true
    try { & $entry -PlanOnly; throw 'Plan accepted an out-of-scope AWS identity.' }
    catch { if ($_.Exception.Message -notlike '*Unexpected AWS account*') { throw } }
    Assert-Trace 'sts'
    $global:CS2Test.wrongAccount = $false
    $global:CS2Test.denyDescribeTags = $true
    try { & $entry -PlanOnly; throw 'Plan continued after an AWS permission failure.' }
    catch { if ($_.Exception.Message -notlike '*EC2 DescribeTags preflight failed*') { throw } }
    Assert-Trace 'sts describe-tags'
    $global:CS2Test.denyDescribeTags = $false
    $planOutput = (& $entry -PlanOnly 6>&1 | Out-String)
    Assert-Trace 'sts describe-tags init validate plan show'
    if ($planOutput -notmatch 'Reviewed plan SHA-256: ([a-f0-9]{64})') { throw 'Plan did not print a review digest.' }
    $approved = $Matches[1]
    try { & $entry -ApprovedPlanSha256 ('0' * 64); throw 'Apply accepted an unreviewed digest.' }
    catch { if ($_.Exception.Message -notlike '*changed since review*') { throw } }
    Assert-Trace 'sts describe-tags init validate plan show'
    $global:CS2Test.reject = $true
    try { & $entry -PlanOnly; throw 'Plan accepted an out-of-scope change.' }
    catch { if ($_.Exception.Message -notlike '*outside the CS2 allowlist*') { throw } }
    Assert-Trace 'sts describe-tags init validate plan show'
    $global:CS2Test.reject = $false
    $global:CS2Test.applyFails = $true
    try { & $entry -ApprovedPlanSha256 $approved; throw 'Expected a Terraform apply failure.' }
    catch { if ($_.Exception.Message -notlike '*terraform failed*') { throw } }
    Assert-Trace 'sts describe-tags init validate plan show apply'
    $global:CS2Test.applyFails = $false
    & $entry -ApprovedPlanSha256 $approved
    Assert-Trace 'sts describe-tags init validate plan show apply output api-check'
    if (!(Get-ChildItem -LiteralPath $root -Filter '*.pre-apply-*.bak')) { throw 'No state backup from reviewed apply.' }
    if (Get-ChildItem -LiteralPath $env:RUNNER_TEMP) { throw 'Run-local deployment files were not removed.' }
    Write-Host 'Windows deployment order, persistent state, and failure gates passed without AWS or SSH.'
} finally {
    Remove-Variable CS2Test -Scope Global
    $resolved = (Resolve-Path -LiteralPath $work).Path
    if ($resolved -ceq $work -and (Split-Path $resolved -Leaf) -match '^cs2-test-[a-f0-9]{32}$') {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
