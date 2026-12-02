#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../../scripts/powershell-compat.ps1')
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
foreach ($actions in @(@('delete'), @('create', 'delete'), @('delete', 'create'))) {
    $change.actions = $actions
    & $guard -Account $account -Region $region -AllowReviewedLifecycle -PlanJson (ConvertTo-Json $plan -Depth 16)
}
$change.actions = @('forget')
Assert-Rejected { & $guard -Account $account -Region $region -AllowReviewedLifecycle -PlanJson (ConvertTo-Json $plan -Depth 16) } '*Unexpected change*'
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

$bootstrap = Join-Path $repo 'scripts/bootstrap-deploy-permissions.ps1'
$writePolicy = & $bootstrap -Mode Managed -PrintPolicy | ConvertFrom-Cs2Json -AsHashtable
$deployPolicy = & $bootstrap -Mode Inline -PrintPolicy | ConvertFrom-Cs2Json -AsHashtable
$readPolicy = Get-Content -Raw -LiteralPath (Join-Path $repo 'terraform/policies/github-deploy-read.json') | ConvertFrom-Cs2Json -AsHashtable
$execPolicy = Get-Content -Raw -LiteralPath (Join-Path $repo 'terraform/policies/execution-boundary.json') | ConvertFrom-Cs2Json -AsHashtable

function Copy-Policy($Policy) { ConvertTo-Json $Policy -Depth 40 | ConvertFrom-Cs2Json -AsHashtable }
function Assert-RegionalFence($Policy) {
    $fences = @($Policy.Statement | Where-Object {
        $_.Effect -ceq 'Deny' -and $_.Action -ccontains 'ec2:*' -and $_.Resource -ceq '*' -and $_.Count -eq 4 -and
        ($_.Condition | ConvertTo-Json -Compress) -ceq ('{"StringNotEquals":{"aws:RequestedRegion":"' + $region + '"}}')
    })
    if ($fences.Count -ne 1) { throw 'Missing the explicit EC2 regional deny.' }
}
function Assert-Ec2ReadPolicy($Policy, [switch]$Inline) {
    if ($Inline) { Assert-RegionalFence $Policy }
    $regionalAllow = '{"StringEquals":{"aws:RequestedRegion":"' + $region + '"}}'
    $allows = @($Policy.Statement | Where-Object Effect -CEQ 'Allow')
    $actions = $allows | ForEach-Object { $_.Action }
    if ($actions | Where-Object { $_ -match '^\*|^ec2:.*[?*]' }) { throw 'Unexpected wildcard grant in the deployment policy.' }
    foreach ($required in 'ec2:DescribeAddressesAttribute','ec2:DescribeInstances','ec2:DescribeInstanceStatus','ec2:DescribeInstanceTypes',
        'ec2:DescribeInstanceCreditSpecifications','ec2:DescribeTags') {
        $grants = @($allows | Where-Object { $_.Action -ccontains $required })
        if ($grants.Count -ne 1 -or $grants[0].Resource -cne '*' -or $grants[0].NotResource) {
            throw "Missing or invalid EC2 read: $required."
        }
        $condition = $grants[0].Condition
        if ((!$Inline -or $condition) -and ($condition | ConvertTo-Json -Compress) -cne $regionalAllow) {
            throw "Missing or invalid EC2 regional allow: $required."
        }
    }
}
Assert-Ec2ReadPolicy $readPolicy
Assert-Ec2ReadPolicy $deployPolicy -Inline
Assert-RegionalFence $writePolicy
$webAcl = "arn:aws:wafv2:${region}:${account}:regional/webacl/innovatech-cs2-mock/*"
$stage = "arn:aws:apigateway:${region}::/restapis/1rxz3t85f1/stages/cs2"
function Assert-WafReadPolicy($Policy) {
    foreach ($action in 'wafv2:GetWebACL','wafv2:GetWebACLForResource') {
        $expectedResources = @($webAcl)
        if ($action -ceq 'wafv2:GetWebACLForResource') { $expectedResources += $stage }
        $grants = @($Policy.Statement | Where-Object { $_.Effect -ceq 'Allow' -and $_.Action -ccontains $action })
        $resources = @($grants | ForEach-Object Resource)
        if (!$resources -or ($grants | Where-Object { $_.Condition -or $_.NotResource }) -or
            (Compare-Object $expectedResources $resources -CaseSensitive)) {
            throw "Unexpected WAF resources for $action."
        }
    }
}
Assert-WafReadPolicy $readPolicy
Assert-WafReadPolicy $deployPolicy
$brokenWaf = Copy-Policy $readPolicy
($brokenWaf.Statement | Where-Object { $_.Resource -ceq $stage }).Resource = '*'
Assert-Rejected { Assert-WafReadPolicy $brokenWaf } '*Unexpected WAF resources for wafv2:GetWebACLForResource*'
$readActions = @($readPolicy.Statement | ForEach-Object {
    if ($_.Effect -cne 'Allow') { throw 'Expected read-only allow statements in the managed policy.' }
    $_.Action
})
$writeActions = @($writePolicy.Statement | Where-Object Effect -CEQ 'Allow' | ForEach-Object { $_.Action })
if ($readActions | Where-Object { $_ -cnotmatch '^(\w+:(Get|Describe|List)[A-Za-z]+|apigateway:GET)$' -or $writeActions -ccontains $_ }) {
    throw 'The managed policy must contain only read actions, separate from the inline write policy.'
}

$brokenRead = Copy-Policy $readPolicy
$brokenGrant = $brokenRead.Statement | Where-Object { $_.Action -ccontains 'ec2:DescribeTags' }
$brokenGrant.Action = @($brokenGrant.Action | Where-Object { $_ -cne 'ec2:DescribeTags' })
Assert-Rejected { Assert-Ec2ReadPolicy $brokenRead } '*Missing or invalid EC2 read: ec2:DescribeTags*'
$missingAddressRead = Copy-Policy $deployPolicy
$brokenGrant = $missingAddressRead.Statement | Where-Object { $_.Action -ccontains 'ec2:DescribeAddressesAttribute' }
$brokenGrant.Action = @($brokenGrant.Action | Where-Object { $_ -cne 'ec2:DescribeAddressesAttribute' })
Assert-Rejected { Assert-Ec2ReadPolicy $missingAddressRead -Inline } '*Missing or invalid EC2 read: ec2:DescribeAddressesAttribute*'
$brokenRead = Copy-Policy $readPolicy
($brokenRead.Statement | Where-Object { $_.Action -ccontains 'ec2:DescribeTags' }).Remove('Condition') | Out-Null
Assert-Rejected { Assert-Ec2ReadPolicy $brokenRead } '*Missing or invalid EC2 regional allow*'
$brokenInline = Copy-Policy $deployPolicy
$brokenInline.Statement = @($brokenInline.Statement | Where-Object { $_.Effect -cne 'Deny' -or $_.Action -cnotcontains 'ec2:*' })
Assert-Rejected { Assert-Ec2ReadPolicy $brokenInline -Inline } '*Missing the explicit EC2 regional deny*'
Assert-Rejected { Assert-Ec2ReadPolicy $writePolicy -Inline } '*Missing or invalid EC2 read*'

foreach ($policy in $writePolicy,$deployPolicy) {
    $deletes = @($policy.Statement | Where-Object { $_.Effect -ceq 'Allow' -and $_.Action -ccontains 'apigateway:DELETE' })
    if ($deletes.Count -ne 1 -or $deletes[0].Resource -cne 'arn:aws:apigateway:eu-west-1::/restapis/1rxz3t85f1/deployments/pj5dlg') {
        throw 'API Gateway deletion must be restricted to the obsolete deployment.'
    }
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

. (Join-Path $repo 'scripts/recover-infrastructure-state.ps1')
function Get-BootstrapDocument([string]$Uri) {
    if (!$Uri.StartsWith('file://', 'Ordinal')) { throw 'Expected an AWS CLI policy file URI.' }
    Get-Content -Raw -LiteralPath $Uri.Substring(7) | ConvertFrom-Cs2Json -AsHashtable
}
function Assert-BootstrapTarget([string]$Role, [string]$PolicyArn) {
    if ($Role -cne $deploymentRole -or $PolicyArn -cne $readArn) { throw 'Bootstrap used the wrong role or managed policy.' }
}
function aws {
    $global:LASTEXITCODE = 0
    switch ("$($args[0])/$($args[1])") {
        'sts/get-caller-identity' { @{ Account = $account; Arn = $fixture.principal } | ConvertTo-Json -Compress }
        'iam/list-role-policies' {
            if ($args[3] -cne $deploymentRole) { throw 'Bootstrap listed an unexpected role.' }
            '{"PolicyNames":["cs2-deploy-inline"]}'
        }
        'iam/get-policy' {
            Assert-BootstrapTarget $deploymentRole $args[3]
            if ($fixture.managed) {
                @{ Policy = @{ DefaultVersionId = $fixture.version; PermissionsBoundaryUsageCount = 0 } } | ConvertTo-Json -Compress
            }
            else {
                $global:LASTEXITCODE = 254
                'An error occurred (NoSuchEntity) when calling the GetPolicy operation'
            }
        }
        'iam/create-policy' {
            if ($args[3] -cne "$deploymentRole-read" -or $fixture.managed) { throw 'Unexpected managed policy creation.' }
            $fixture.managed = Get-BootstrapDocument $args[5]
        }
        'iam/list-entities-for-policy' {
            Assert-BootstrapTarget $deploymentRole $args[3]
            $roles = @()
            if ($fixture.attached) { $roles += @{ RoleName = $deploymentRole } }
            if ($fixture.foreignAttachment) { $roles += @{ RoleName = 'foreign-role' } }
            @{ PolicyRoles = $roles; PolicyUsers = @(); PolicyGroups = @() } | ConvertTo-Json -Compress -Depth 8
        }
        'iam/get-policy-version' {
            Assert-BootstrapTarget $deploymentRole $args[3]
            if ($args[5] -cne $fixture.version) { throw 'Bootstrap read an unexpected managed policy version.' }
            @{ PolicyVersion = @{ Document = $fixture.managed } } | ConvertTo-Json -Compress -Depth 40
        }
        'iam/create-policy-version' {
            Assert-BootstrapTarget $deploymentRole $args[3]
            if ($args[6] -cne '--set-as-default' -or $fixture.version -cne 'v1') { throw 'Expected one new default version.' }
            $fixture.managed = Get-BootstrapDocument $args[5]
            $fixture.version = 'v2'
            '{"PolicyVersion":{"IsDefaultVersion":true,"VersionId":"v2"}}'
        }
        'iam/attach-role-policy' {
            Assert-BootstrapTarget $args[3] $args[5]
            if (!$fixture.managed -or $fixture.attached) { throw 'Bootstrap attempted to attach a missing or already attached policy.' }
            if (!$fixture.suppressAttachment) { $fixture.attached = $args[5] }
        }
        'iam/list-attached-role-policies' {
            if ($args[3] -cne $deploymentRole) { throw 'Bootstrap checked an unexpected role.' }
            if ($fixture.attached) {
                @{ AttachedPolicies = @(@{ PolicyArn = $fixture.attached }) } | ConvertTo-Json -Compress
            } else { '{"AttachedPolicies":[]}' }
        }
        'iam/put-role-policy' {
            if ($args[3] -cne $deploymentRole -or $args[5] -cne 'cs2-deploy-inline') { throw 'Bootstrap wrote an unexpected inline policy.' }
            $fixture.inline = Get-BootstrapDocument $args[7]
        }
        'ec2/describe-addresses' {
            Assert-RecoveryRead 'ec2:DescribeAddresses'
            $fixture.eip | ConvertTo-Json -Compress -Depth 8
        }
        'wafv2/get-web-acl-for-resource' {
            Assert-RecoveryRead 'wafv2:GetWebACLForResource'
            Assert-RecoveryRead 'wafv2:GetWebACL'
            @{ WebACL = @{ ARN = $fixture.associatedAcl } } | ConvertTo-Json -Compress -Depth 8
        }
        'ec2/describe-instances' {
            Assert-RecoveryRead 'ec2:DescribeInstances'
            $fixture.instance | ConvertTo-Json -Compress -Depth 8
        }
        'ec2/describe-instance-status' {
            Assert-RecoveryRead 'ec2:DescribeInstanceStatus'
            if ($fixture.errorCode) {
                $global:LASTEXITCODE = 254
                "An error occurred ($($fixture.errorCode)) when calling the DescribeInstanceStatus operation"
            } else {
                @{ InstanceId = $fixture.instance.InstanceId; InstanceStatus = @{ Status = $fixture.status }; SystemStatus = @{ Status = 'ok' } } |
                    ConvertTo-Json -Compress
            }
        }
        default { throw 'Unexpected test AWS operation.' }
    }
}
function Assert-RecoveryRead([string]$Action) {
    $statements = @($fixture.inline.Statement)
    if ($fixture.attached -ceq $readArn) { $statements += $fixture.managed.Statement }
    if (!($statements | Where-Object { $_.Effect -ceq 'Allow' -and $_.Action -ccontains $Action })) {
        throw "The bootstrapped permissions do not cover $Action."
    }
}
function Assert-BootstrapDocument($Actual, $Expected) {
    if ((ConvertTo-Json $Actual -Compress -Depth 40) -cne (ConvertTo-Json $Expected -Compress -Depth 40)) {
        throw 'Bootstrap installed a document that differs from the checked policy.'
    }
}
function Assert-ManagedBootstrap {
    if ($fixture.attached -cne $readArn) { throw 'Bootstrap did not attach the read policy to the deploy role.' }
    Assert-BootstrapDocument $fixture.managed $readPolicy
    Assert-BootstrapDocument $fixture.inline $writePolicy
}
function Assert-RecoveryFailure([string]$Category) {
    try { Assert-Cs2ResourceHealthy $resource $expected $region }
    catch {
        if ($_.Exception.Data['RecoveryCategory'] -ceq $Category) { return }
        throw
    }
    throw "Expected recovery to stop with $Category."
}
$deploymentRole = 'innovatech-cs2-github-deploy'
$readArn = "arn:aws:iam::${account}:policy/$deploymentRole-read"
$fixture = @{
    principal = "arn:aws:sts::${account}:assumed-role/cs2-bootstrap-fixture/test"
    managed = $null; inline = $writePolicy; attached = $null; suppressAttachment = $true
    version = 'v1'; foreignAttachment = $false
    errorCode = $null; status = 'ok'
    instance = @{
        InstanceId = 'i-00000000000000001'; InstanceType = 't3.small'; SubnetId = 'subnet-test'
        PrivateIpAddress = '10.72.0.10'; State = @{ Name = 'running' }
        Tags = @(@{ Key = 'Project'; Value = 'innovatech-cs2' })
    }
}
$resource = @{ Id = $fixture.instance.InstanceId; Type = 'aws_instance' }
$expected = @{ instance_type = 't3.small'; subnet_id = 'subnet-test'; private_ip = '10.72.0.10' }
Assert-Rejected { & $bootstrap -Mode Managed -Apply; Assert-ManagedBootstrap } '*did not attach the read policy*'
Assert-Rejected { Assert-Cs2ResourceHealthy $resource $expected $region } '*permissions do not cover ec2:DescribeInstances*'
$fixture.suppressAttachment = $false
& $bootstrap -Mode Managed -Apply
Assert-ManagedBootstrap
Assert-Cs2ResourceHealthy $resource $expected $region
$fixture.managed = Copy-Policy $readPolicy
$eipGrant = $fixture.managed.Statement | Where-Object { $_.Action -ccontains 'ec2:DescribeAddressesAttribute' }
$eipGrant.Action = @($eipGrant.Action | Where-Object { $_ -cne 'ec2:DescribeAddressesAttribute' })
$fixture.foreignAttachment = $true
Assert-Rejected { & $bootstrap -Mode Managed -Apply } '*in use outside the deployment role*'
$fixture.foreignAttachment = $false
& $bootstrap -Mode Managed -Apply
if ($fixture.version -cne 'v2') { throw 'Bootstrap did not promote the existing managed policy.' }
Assert-ManagedBootstrap
& $bootstrap -Mode Managed -Apply

$fixture.managed = $null
$fixture.attached = $null
& $bootstrap -Mode Inline -Apply
Assert-BootstrapDocument $fixture.inline $deployPolicy
if ($fixture.managed -or $fixture.attached) { throw 'Inline bootstrap used the managed policy path.' }
$fixture.inline = $writePolicy
Assert-Rejected { Assert-Cs2ResourceHealthy $resource $expected $region } '*permissions do not cover ec2:DescribeInstances*'
$fixture.inline = $deployPolicy
Assert-Cs2ResourceHealthy $resource $expected $region
$fixture.eip = @{
    AllocationId = 'eipalloc-00000000000000001'; AssociationId = 'eipassoc-00000000000000001'
    InstanceId = $fixture.instance.InstanceId; PublicIp = '192.0.2.10'; NetworkInterfaceId = 'eni-00000000000000001'
    Tags = @(@{ Key = 'Project'; Value = 'innovatech-cs2' })
}
$eip = @{ Type = 'aws_eip'; Id = $fixture.eip.AllocationId }
$expectedEip = @{
    instance = $fixture.eip.InstanceId; public_ip = $fixture.eip.PublicIp
    association_id = $fixture.eip.AssociationId; network_interface = $fixture.eip.NetworkInterfaceId
}
Assert-Cs2ResourceHealthy $eip $expectedEip $region
$fixture.eip.NetworkInterfaceId = 'eni-00000000000000002'
Assert-Rejected { Assert-Cs2ResourceHealthy $eip $expectedEip $region } '*not attached to the expected instance and interface*'
$fixture.eip.NetworkInterfaceId = $expectedEip.network_interface
$fixture.eip.InstanceId = 'i-00000000000000002'
Assert-Rejected { Assert-Cs2ResourceHealthy $eip $expectedEip $region } '*not attached to the expected instance*'

$gatewayAddress = 'module.network.aws_instance.host["gateway"]'
$eipAddress = 'module.network.aws_eip.gateway'
$subnetAddress = 'module.network.aws_subnet.host["gateway"]'
$topology = [ordered]@{
    $gatewayAddress = @{
        id = $expectedEip.instance; primary_network_interface_id = $expectedEip.network_interface; subnet_id = 'subnet-test'
        public_ip = $expectedEip.public_ip; associate_public_ip_address = $true
    }
    $eipAddress = $expectedEip + @{ id = $eip.Id }
    $subnetAddress = @{ id = 'subnet-test'; map_public_ip_on_launch = $false }
}
foreach ($hostName in 'monitoring','soar') {
    foreach ($route in 'private','vpn') {
        $routeAddress = 'module.network.aws_route.{0}["{1}"]' -f $route,$hostName
        $topology[$routeAddress] = @{ id = "$route-$hostName"; network_interface_id = $expectedEip.network_interface }
    }
}
$topologyPlan = @{ complete = $true; resource_changes = @(foreach ($address in $topology.Keys) {
    @{ address = $address; mode = 'managed'; provider_name = $provider
       change = @{ actions = @('no-op'); before = $topology[$address]; after = $topology[$address].Clone() } }
}) }
$networkResources = @(
    @{ Address = $gatewayAddress; Id = $expectedEip.instance }
    @{ Address = $eipAddress; Id = $eip.Id }
)
Assert-Cs2GatewayTopology $topologyPlan $networkResources
$gatewayChange = $topologyPlan.resource_changes[0].change
$gatewayChange.actions = @('delete','create')
$gatewayChange.replace_paths = ,@('associate_public_ip_address')
Assert-Rejected { Assert-Cs2GatewayTopology $topologyPlan $networkResources } '*Replacement paths: associate_public_ip_address*'
$gatewayChange.actions = @('no-op')
$eipChange = $topologyPlan.resource_changes[1].change
$eipChange.actions = @('update')
Assert-Rejected { Assert-Cs2GatewayTopology $topologyPlan $networkResources } '*Actions: update*'
$eipChange.actions = @('no-op')
$eipChange.after.network_interface = 'eni-00000000000000002'
Assert-Rejected { Assert-Cs2GatewayTopology $topologyPlan $networkResources } '*does not preserve the Gateway public IP*'
$eipChange.after.network_interface = $expectedEip.network_interface
foreach ($routeChange in $topologyPlan.resource_changes | Where-Object address -CLike '*aws_route.*') {
    $routeChange.change.actions = @('update')
    Assert-Rejected { Assert-Cs2GatewayTopology $topologyPlan $networkResources } '*Actions: update*'
    $routeChange.change.actions = @('no-op')
}
$topologyPlan.resource_changes[2].change.after.map_public_ip_on_launch = $true
Assert-Rejected { Assert-Cs2GatewayTopology $topologyPlan $networkResources } '*disable automatic public IP assignment*'

$expectedWaf = @{ web_acl_arn = $webAcl.Replace('*','00000000-0000-0000-0000-000000000001'); resource_arn = $stage }
$association = @{ Type = 'aws_wafv2_web_acl_association'; Id = "$($expectedWaf.web_acl_arn),$stage" }
$fixture.associatedAcl = $expectedWaf.web_acl_arn
Assert-Cs2ResourceHealthy $association $expectedWaf $region
$fixture.associatedAcl = $fixture.associatedAcl.Replace('innovatech-cs2-mock','other')
Assert-Rejected { Assert-Cs2ResourceHealthy $association $expectedWaf $region } '*associated with a different WebACL*'
$fixture.errorCode = 'UnauthorizedOperation'
Assert-RecoveryFailure 'AwsAccessDenied'
$fixture.errorCode = 'RequestLimitExceeded'
Assert-RecoveryFailure 'AwsTemporaryError'
$fixture.errorCode = 'InvalidInstanceID.NotFound'
Assert-RecoveryFailure 'ResourceMissing'
$fixture.errorCode = $null
$fixture.status = 'impaired'
Assert-RecoveryFailure 'ResourceUnhealthy'
$fixture.instance.SubnetId = 'foreign-subnet'
Assert-RecoveryFailure 'ConfigurationMismatch'
$fixture.instance.Tags[0].Value = 'innovatech-cs1'
Assert-RecoveryFailure 'StateMismatch'
Write-Host 'Terraform plan, state, Boundary, IAM bootstrap, and EC2 recovery tests passed.'
