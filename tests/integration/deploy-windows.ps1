#Requires -Version 7.3
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$repo = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$work = Join-Path ([IO.Path]::GetTempPath()) ("cs2-test-" + [guid]::NewGuid().ToString('N'))
$root = Join-Path $work 'persistent state'
$env:RUNNER_TEMP = Join-Path $work 'runner work/temp'
$env:RUNNER_NAME = 'innovatech-cs2-runner'
$env:CS2_DEPLOY_ROOT = $root
$env:CS2_AWS_ACCOUNT = '228755392058'
$env:CS2_AWS_REGION = 'eu-west-1'
$env:CS2_ROLE_ARN = 'arn:aws:iam::228755392058:role/innovatech-cs2-github-deploy'
$env:CS2_MANAGEMENT_HOST = 'management.invalid'
$env:CS2_MANAGEMENT_USER = 'cs2'
$env:CS2_INIT_STATE = 'true'
$env:GITHUB_SHA = '0123456789012345678901234567890123456789'
$env:AWS_ACCESS_KEY_ID = 'fixture'
$env:AWS_SECRET_ACCESS_KEY = 'fixture'
$env:AWS_SESSION_TOKEN = 'fixture'
$global:CS2Test = @{}
$global:CS2Test.trace = [Collections.Generic.List[string]]::new()
$global:CS2Test.reject = $false
$global:CS2Test.wrongAccount = $false
$global:CS2Test.applyFails = $false
$global:CS2Test.plan = $null
$global:CS2Test.hosts = @{ gateway = '10.72.0.10'; monitoring = '10.72.10.10'; soar = '10.72.20.10' }
$global:CS2Test.ids = @{ gateway = 'i-00000000000000001'; monitoring = 'i-00000000000000002'; soar = 'i-00000000000000003' }
$global:CS2Test.public = '198.51.100.20'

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
        'get-console-output' {
            @{Output="BEGIN SSH HOST KEY FINGERPRINTS`n256 SHA256:$('A' * 43) (ED25519)`nEND SSH HOST KEY FINGERPRINTS"} |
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
        'show' { if ($args[-1] -ne $global:CS2Test.plan) { throw 'The inspected plan was not produced by this run.' }; '{"complete":true}' }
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
function python {
    $global:LASTEXITCODE = 0
    if ($args[0] -eq '--version') { return }
    if ($args -contains '--state') { return }
    $global:CS2Test.trace.Add('guard')
    if (($input | Out-String) -notmatch '"complete"') { throw 'The plan guard received no JSON.' }
    if ($global:CS2Test.reject) { $global:LASTEXITCODE = 9 }
}
function ssh {
    $global:LASTEXITCODE = 0
    switch -Wildcard ($args[-1]) {
        '* preflight' {
            if (($input | Out-String) -notmatch 'ansible-inventory') { throw 'Preflight script was not transmitted.' }
            $global:CS2Test.trace.Add('preflight')
            'ssh-ed25519 AAAA'
        }
        'mktemp *' { '/tmp/innovatech-cs2.abcdefghij' }
        'cd *' { $global:CS2Test.trace.Add('management-deploy') }
        'rm *' { $global:CS2Test.trace.Add('remote-cleanup') }
    }
}
function scp { $global:LASTEXITCODE = 0; $global:CS2Test.trace.Add('upload') }
function Invoke-RestMethod {
    param($Uri, $TimeoutSec)
    $global:CS2Test.trace.Add('api-check')
    @{service='innovatech-cs2'; status='ok'}
}

function Assert-Trace([string]$Expected) {
    if (($global:CS2Test.trace -join ' ') -cne $Expected) { throw "Unexpected deployment trace: $global:CS2Test.trace" }
    $global:CS2Test.trace.Clear()
}

function Test-Rejected([string]$Message) {
    try { & "$repo/scripts/deploy.ps1" }
    catch { if ($_.Exception.Message -like $Message) { return }; throw }
    throw 'Expected the deployment to stop.'
}

try {
    New-Item -ItemType Directory -Force -Path $root,$env:RUNNER_TEMP | Out-Null
    foreach ($name in 'sandbox.tfvars','management-ssh.key','management-known-hosts') {
        New-Item -ItemType File -Path (Join-Path $root $name) | Out-Null
    }
    $env:CS2_INIT_STATE = 'false'
    Test-Rejected '*state is missing*'
    Assert-Trace ''
    $env:CS2_INIT_STATE = 'true'
    & "$repo/scripts/deploy.ps1" -Preflight
    Assert-Trace 'preflight'
    $global:CS2Test.wrongAccount = $true
    Test-Rejected '*STS caller*'
    Assert-Trace 'preflight sts'
    $global:CS2Test.wrongAccount = $false
    $lock = [IO.File]::Open((Join-Path $root 'deployment.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
    try {
        Test-Rejected '*persistent CS2 deployment lock*'
        Assert-Trace 'preflight sts'
    } finally { $lock.Dispose() }
    $global:CS2Test.reject = $true
    Test-Rejected '*python exited*'
    Assert-Trace 'preflight sts init validate plan show guard'
    $global:CS2Test.reject = $false
    $global:CS2Test.applyFails = $true
    Test-Rejected '*terraform exited*'
    Assert-Trace 'preflight sts init validate plan show guard apply'
    New-Item -ItemType File -Path (Join-Path $root 'innovatech-cs2.tfstate') | Out-Null
    $global:CS2Test.applyFails = $false
    & "$repo/scripts/deploy.ps1"
    Assert-Trace 'preflight sts init validate plan show guard apply output archive upload management-deploy api-check remote-cleanup'
    if (Get-ChildItem -LiteralPath $env:RUNNER_TEMP) { throw 'Run-local deployment files were not removed.' }
    Write-Host 'Windows deployment order, persistent state, and failure gates passed without AWS or SSH.'
} finally {
    Remove-Variable CS2Test -Scope Global
    $resolved = (Resolve-Path -LiteralPath $work).Path
    if ($resolved -ceq $work -and (Split-Path $resolved -Leaf) -match '^cs2-test-[a-f0-9]{32}$') {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
