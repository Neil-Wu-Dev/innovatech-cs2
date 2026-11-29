#Requires -Version 7.3
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$guard = Join-Path $repo 'scripts/check-plan.ps1'
$account = '228755392058'
$region = 'eu-west-1'
$prefix = "arn:aws:iam::${account}:role/innovatech-cs2-"
$boundary = "arn:aws:iam::${account}:policy/innovatech-cs2-execution-boundary"
$provider = 'registry.terraform.io/hashicorp/aws'

function Assert-Rejected([scriptblock]$Command, [string]$Expected) {
    try { & $Command }
    catch { if ($_.Exception.Message -like $Expected) { return }; throw }
    throw "Expected the guard to reject the input: $Expected"
}
function Invoke-Guard([string]$TargetAccount = $account, [string]$TargetRegion = $region) {
    & $guard -Account $TargetAccount -Region $TargetRegion -PlanJson (ConvertTo-Json $plan -Depth 16)
}

$address = 'module.network.aws_instance.host["gateway"]'
$owned = @{ tags_all = @{ Project = 'innovatech-cs2' } }
$change = @{ actions = @('create'); before = $null; after = $owned }
$item = @{ address = $address; mode = 'managed'; provider_name = $provider; change = $change }
$plan = @{
    variables = @{ aws_account_id = @{ value = $account }; aws_region = @{ value = $region } }
    complete = $true; errored = $false; resource_changes = @($item)
}
Invoke-Guard
$change.actions = @('no-op')
Invoke-Guard
Assert-Rejected { Invoke-Guard '999999999999' $region } '*another AWS account or region*'
Assert-Rejected { Invoke-Guard $account 'us-east-1' } '*another AWS account or region*'
$plan.complete = $false
Assert-Rejected { Invoke-Guard } '*incomplete*'
$plan.complete = $true
$plan.errored = $true
Assert-Rejected { Invoke-Guard } '*errored*'
$plan.errored = $false
$plan.action_invocations = @(@{ address = 'action.example' })
Assert-Rejected { Invoke-Guard } '*action invocations*'
$plan.Remove('action_invocations')

foreach ($actions in @(@('delete'), @('create', 'delete'), @('delete', 'create'), @('forget'))) {
    $change.actions = $actions
    Assert-Rejected { Invoke-Guard } '*Unexpected change*'
}
$change.actions = @('delete', 'create')
$item.address = 'module.a1.aws_lambda_function.a1["block-ip"]'
$item.action_reason = 'replace_because_tainted'
Assert-Rejected {
    & $guard -Account $account -Region $region -PlanJson (ConvertTo-Json $plan -Depth 16) -ConfirmApiDeploymentCleanup
} '*Unexpected change*'
$item.Remove('action_reason')
$item.address = 'module.a1.aws_api_gateway_deployment.mock'
$change.actions = @('create', 'delete')
$change.before = @{ rest_api_id = 'fixture-api' }
$change.after = @{ rest_api_id = 'fixture-api' }
Assert-Rejected { Invoke-Guard } '*Unexpected change*'
& $guard -Account $account -Region $region -PlanJson (ConvertTo-Json $plan -Depth 16) -ConfirmApiDeploymentCleanup
$item.address = $address
$change.before = $null
$change.after = $owned
$change.actions = @('update')
$change.importing = @{ id = 'foreign-id' }
Assert-Rejected { Invoke-Guard } '*Unexpected change*'
$change.Remove('importing')
$item.previous_address = 'module.other.aws_instance.host["gateway"]'
Assert-Rejected { Invoke-Guard } '*Unexpected change*'
$item.Remove('previous_address')

$plan.resource_changes = @()
$plan.resource_drift = @($item)
foreach ($foreign in 'module.network.aws_instance.unapproved', 'module.network.aws_instance.host["another-host"]') {
    $item.address = $foreign
    Assert-Rejected { Invoke-Guard } '*outside the CS2 allowlist*'
}
$item.address = 'module.other.aws_instance.host["gateway"]'
Assert-Rejected { Invoke-Guard } '*Unexpected plan address*'
$item.address = $address
$item.provider_name = 'registry.terraform.io/other/aws'
Assert-Rejected { Invoke-Guard } '*Unexpected provider*'
$item.provider_name = $provider
$change.before = @{ tags_all = @{ Project = 'innovatech-cs1' } }
Assert-Rejected { Invoke-Guard } '*Unexpected project ownership*'
$change.before = $owned
$change.after = @{ tags_all = @{ Project = 'innovatech-cs1' } }
Assert-Rejected { Invoke-Guard } '*Unexpected project ownership*'

$plan.Remove('resource_drift')
$plan.resource_changes = @($item)
$change.after = $owned
foreach ($cidr in '203.0.113.0/23', '999.0.113.0/24') {
    $item.address = 'module.network.aws_vpc_security_group_ingress_rule.host["wg-' + $cidr + '"]'
    Assert-Rejected { Invoke-Guard } '*outside the CS2 allowlist*'
}
$item.address = 'module.network.aws_vpc_security_group_ingress_rule.host["wg-203.0.113.0/24"]'
Invoke-Guard
foreach ($role in 'aws_iam_role.lambda["event-processor"]', 'aws_iam_role.lambda["block-ip"]',
    'aws_iam_role.lambda["unblock-ip"]', 'aws_iam_role.scheduler') {
    $item.address = "module.a1.$role"
    foreach ($wrongBoundary in @($null, $boundary.Replace($account, '999999999999'))) {
        $owned.permissions_boundary = $wrongBoundary
        Assert-Rejected { Invoke-Guard } '*missing the approved boundary*'
    }
    $owned.permissions_boundary = $boundary
    Invoke-Guard
}

$instance = @{ index_key = 'gateway'; attributes = $owned }
$state = @{ version = 4; lineage = 'sample'; resources = @(@{
    module = 'module.network'; mode = 'managed'; type = 'aws_instance'; name = 'host'
    provider = 'provider["' + $provider + '"]'; instances = @($instance)
}) }
$statePath = New-TemporaryFile
try {
    ConvertTo-Json $state -Depth 16 | Set-Content -LiteralPath $statePath
    & $guard -StatePath $statePath
    $instance.deposed = 'a123'
    ConvertTo-Json $state -Depth 16 | Set-Content -LiteralPath $statePath
    Assert-Rejected { & $guard -StatePath $statePath } '*Deposed state instance*'
    $instance.Remove('deposed')
    $owned.tags_all.Project = 'innovatech-cs1'
    ConvertTo-Json $state -Depth 16 | Set-Content -LiteralPath $statePath
    Assert-Rejected { & $guard -StatePath $statePath } '*Unexpected project ownership*'
} finally { Remove-Item -LiteralPath $statePath }

$deployPolicy = Get-Content -Raw -LiteralPath (Join-Path $repo 'terraform/policies/github-deploy.json') | ConvertFrom-Json -AsHashtable
$execPolicy = Get-Content -Raw -LiteralPath (Join-Path $repo 'terraform/policies/execution-boundary.json') | ConvertFrom-Json -AsHashtable
$tagsGrants = @($deployPolicy.Statement | Where-Object { $_.Effect -ceq 'Allow' -and $_.Action -ccontains 'ec2:DescribeTags' })
$ec2RegionFences = @($deployPolicy.Statement | Where-Object {
    $_.Effect -ceq 'Deny' -and $_.Action -ccontains 'ec2:*' -and $_.Resource -ceq '*' -and
    $_.Condition.Count -eq 1 -and $_.Condition.StringNotEquals.Count -eq 1 -and
    $_.Condition.StringNotEquals['aws:RequestedRegion'] -ceq $region
})
if ($tagsGrants.Count -ne 1 -or $tagsGrants[0].Action -cnotcontains 'ec2:DescribeInstances' -or
    $tagsGrants[0].Resource -cne '*' -or $ec2RegionFences.Count -ne 1) {
    throw 'Expected the inline EC2 read permission and regional fence for DescribeTags.'
}
$roles = 'event-processor', 'block-ip', 'unblock-ip', 'scheduler' | ForEach-Object { "$prefix$_" }
$denies = @($deployPolicy.Statement | Where-Object { $_.Action -ceq 'iam:*' })
if ((ConvertTo-Json $deployPolicy -Compress -Depth 32).Length -gt 10240 -or
    $denies.Count -ne 1 -or $denies[0].Effect -cne 'Deny' -or
    (Compare-Object $roles $denies[0].NotResource -CaseSensitive)) { throw 'Unexpected deployment IAM role fence.' }
foreach ($role in $roles) {
    $grants = @($deployPolicy.Statement | Where-Object { $_.Effect -ceq 'Allow' -and $_.Action -ceq 'iam:PassRole' -and $_.Resource -ccontains $role })
    $service = if ($role.EndsWith('-scheduler', 'Ordinal')) { 'scheduler' } else { 'lambda' }
    if ($grants.Count -ne 1 -or $grants[0].Condition.Count -ne 1 -or
        $grants[0].Condition.StringEquals.Count -ne 1 -or
        $grants[0].Condition.StringEquals['iam:PassedToService'] -cne "$service.amazonaws.com") {
        throw "Unexpected deployment PassRole permission for $role."
    }
}
$passes = @($execPolicy.Statement | Where-Object { $_.Action -ceq 'iam:PassRole' })
if ($passes.Count -ne 1 -or $passes[0].Resource -cne "${prefix}scheduler") { throw 'Unexpected runtime PassRole permission.' }
Write-Host 'Terraform plan, state, Boundary, and IAM isolation tests passed.'
