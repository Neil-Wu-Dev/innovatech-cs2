#Requires -Version 5.1
[CmdletBinding(DefaultParameterSetName = 'Plan')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Plan')][string]$Account,
    [Parameter(Mandatory, ParameterSetName = 'Plan')][string]$Region,
    [Parameter(Mandatory, ParameterSetName = 'Plan')][string]$PlanJson,
    [Parameter(ParameterSetName = 'Plan')][switch]$AllowReviewedLifecycle,
    [Parameter(ParameterSetName = 'Plan')][switch]$AllowVerifiedOldApiCleanup,
    [Parameter(Mandatory, ParameterSetName = 'State')][string]$StatePath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'powershell-compat.ps1')
$project = 'innovatech-cs2'
$boundary = 'arn:aws:iam::228755392058:policy/innovatech-cs2-execution-boundary'
$managed = @{
    network = @(
        'aws_vpc.this', 'aws_internet_gateway.this', 'aws_subnet.host', 'aws_route_table.host',
        'aws_route_table_association.host', 'aws_route.internet', 'aws_route.private', 'aws_route.vpn',
        'aws_security_group.host', 'aws_vpc_security_group_ingress_rule.host',
        'aws_vpc_security_group_ingress_rule.nat', 'aws_vpc_security_group_egress_rule.gateway',
        'aws_vpc_security_group_egress_rule.private', 'aws_key_pair.this', 'aws_instance.host', 'aws_eip.gateway',
        'aws_sns_topic.soar', 'aws_sns_topic_subscription.soar', 'aws_iam_role.soar',
        'aws_iam_role_policy.soar', 'aws_iam_instance_profile.soar'
    )
    a1 = @(
        'aws_cloudwatch_event_bus.a1', 'aws_scheduler_schedule_group.a1', 'aws_iam_role.scheduler',
        'aws_iam_role_policy.scheduler', 'aws_iam_role.lambda', 'aws_cloudwatch_log_group.functions',
        'aws_iam_role_policy.lambda', 'aws_lambda_function.a1', 'aws_lambda_function_event_invoke_config.a1',
        'aws_lambda_permission.waf_logs', 'aws_cloudwatch_log_subscription_filter.waf',
        'aws_cloudwatch_event_rule.sqli', 'aws_lambda_permission.events', 'aws_cloudwatch_event_target.block',
        'aws_scheduler_schedule.reconcile', 'aws_api_gateway_rest_api.mock', 'aws_api_gateway_method.mock',
        'aws_api_gateway_integration.mock', 'aws_api_gateway_method_response.ok',
        'aws_api_gateway_integration_response.ok', 'aws_api_gateway_deployment.mock', 'aws_api_gateway_stage.mock',
        'aws_api_gateway_method_settings.throttle', 'aws_wafv2_ip_set.blocked', 'aws_wafv2_web_acl.mock',
        'aws_wafv2_web_acl_association.mock', 'aws_cloudwatch_log_group.waf',
        'aws_wafv2_web_acl_logging_configuration.mock'
    )
}
$data = @{
    network = @('aws_ssm_parameter.ubuntu')
    a1 = @('archive_file.a1', 'aws_caller_identity.current', 'aws_partition.current', 'aws_region.current')
}
$privateHosts = @('monitoring', 'soar')
$allHosts = @('gateway') + $privateHosts
$functions = @('event-processor', 'block-ip', 'unblock-ip')
$ingressRule = 'aws_vpc_security_group_ingress_rule.host'
$indexes = @{
    'aws_instance.host' = $allHosts
    'aws_subnet.host' = $allHosts
    'aws_route_table.host' = $allHosts
    'aws_route_table_association.host' = $allHosts
    'aws_security_group.host' = $allHosts
    'aws_route.private' = $privateHosts
    'aws_route.vpn' = $privateHosts
    'aws_iam_role.lambda' = $functions
    'aws_iam_role_policy.lambda' = $functions
    'archive_file.a1' = $functions
    'aws_cloudwatch_log_group.functions' = $functions
    'aws_lambda_function.a1' = $functions
    'aws_lambda_function_event_invoke_config.a1' = $functions
    $ingressRule = @(
        'gateway_bootstrap', 'gateway_ssh', 'dns_tcp', 'dns_udp', 'monitoring_ssh', 'soar_ssh',
        'grafana', 'loki_vpn', 'loki_gateway', 'loki_soar', 'prometheus_vpn', 'prometheus_gw',
        'prometheus_soar', 'shuffle_ui', 'shuffle_grafana', 'responder_metrics'
    )
    'aws_vpc_security_group_ingress_rule.nat' = @('10.72.10.0/24', '10.72.20.0/24')
    'aws_vpc_security_group_egress_rule.private' = @(
        foreach ($node in $privateHosts) {
            foreach ($port in 80, 443, 3001, 3100, 9090, 9080, 587, 465) { "$node-$port" }
        }
    )
}

function Test-ResourceIndex([string]$Resource, [string]$Index) {
    if ($Resource -ceq $ingressRule -and $Index.StartsWith('wg-', 'Ordinal')) {
        if ($Index -cnotmatch '^wg-((?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3})/(2[4-9]|3[0-2])$') {
            return $false
        }
        $ip = $null
        return [Net.IPAddress]::TryParse($Matches[1], [ref]$ip)
    }
    if ($indexes.ContainsKey($Resource)) { return $indexes[$Resource] -ccontains $Index }
    return $Index -ceq ''
}

function Assert-Resource([System.Collections.IDictionary]$Item, [switch]$CheckBoundary) {
    $address = $Item['address']
    $change = $Item['change']
    $parts = [regex]::Match($address, '\Amodule\.(network|a1)\.(data\.)?([a-z0-9_]+\.[a-z0-9_]+)(?:\["([^"\\]+)"\])?\z')
    $isData = $Item['mode'] -ceq 'data'
    if (!$parts.Success -or $Item['mode'] -cnotin @('managed', 'data') -or $parts.Groups[2].Success -ne $isData) {
        throw "Unexpected plan address: $address"
    }
    $resources = if ($isData) { $data } else { $managed }
    $resource = $parts.Groups[3].Value
    if ($resources[$parts.Groups[1].Value] -cnotcontains $resource -or
        !(Test-ResourceIndex $resource $parts.Groups[4].Value)) {
        throw "Resource is outside the CS2 allowlist: $address"
    }
    $provider = if ($resource -ceq 'archive_file.a1') { 'archive' } else { 'aws' }
    if ($Item['provider_name'] -isnot [string] -or $Item['provider_name'] -cne "registry.terraform.io/hashicorp/$provider") {
        throw "Unexpected provider for $address"
    }
    $actions = if ($isData) { 'read', 'no-op' } else { 'create', 'update', 'no-op' }
    $actual = $change['actions']
    $safeSingle = $actual -is [array] -and $actual.Count -eq 1 -and $actual[0] -cin $actions
    $reviewedLifecycle = $AllowReviewedLifecycle -and !$isData -and $actual -is [array] -and
        (($actual -join ',') -cin @('delete', 'delete,create', 'create,delete'))
    $safeApiRedeploy = (
        $CheckBoundary -and
        $address -ceq 'module.a1.aws_api_gateway_deployment.mock' -and
        $actual -is [array] -and
        $actual.Count -eq 2 -and
        $actual[0] -ceq 'create' -and
        $actual[1] -ceq 'delete' -and
        $change['before'] -is [System.Collections.IDictionary] -and
        $change['after'] -is [System.Collections.IDictionary] -and
        $change['before']['rest_api_id'] -is [string] -and
        $change['before']['rest_api_id'].Length -gt 0 -and
        $change['before']['rest_api_id'] -ceq $change['after']['rest_api_id']
    )
    $safeOldApiCleanup = (
        $CheckBoundary -and
        $AllowVerifiedOldApiCleanup -and
        $address -ceq 'module.a1.aws_api_gateway_deployment.mock' -and
        $Item.Contains('deposed') -and
        $actual -is [array] -and
        $actual.Count -eq 1 -and
        $actual[0] -ceq 'delete' -and
        $change['before'] -is [System.Collections.IDictionary] -and
        $change['before']['id'] -ceq 'pj5dlg' -and
        $change['before']['rest_api_id'] -ceq '1rxz3t85f1' -and
        $null -eq $change['after']
    )
    if ((!$safeSingle -and !$safeApiRedeploy -and !$safeOldApiCleanup -and !$reviewedLifecycle) -or
        $change.Contains('importing') -or $Item.Contains('previous_address')) {
        throw "Unexpected change for ${address}: $($actual -join ', ')"
    }
    if (!$isData) {
        foreach ($values in @($change['before'], $change['after'])) {
            if ($null -ne $values -and $values.Contains('tags_all') -and
                ($values['tags_all'] -isnot [System.Collections.IDictionary] -or
                    $values['tags_all']['Project'] -isnot [string] -or $values['tags_all']['Project'] -cne $project)) {
                throw "Unexpected project ownership: $address"
            }
        }
    }
    if ($CheckBoundary -and ($actual -join ',') -cne 'delete' -and
        $address.StartsWith('module.a1.aws_iam_role.', 'Ordinal') -and
        ($null -eq $change['after'] -or $change['after']['permissions_boundary'] -isnot [string] -or
            $change['after']['permissions_boundary'] -cne $boundary)) {
        throw "CS2 runtime role is missing the approved boundary: $address"
    }
    if ($CheckBoundary -and $null -ne $change['after']) {
        $after = $change['after']
        if ($address -ceq 'module.network.aws_iam_role.soar' -and
            ($after['name'] -cne "$project-soar-sns" -or
            $after['permissions_boundary'] -cne "arn:aws:iam::${Account}:policy/$project-soar-sns-boundary")) {
            throw "Unexpected SOAR role or permissions boundary: $address"
        }
        if ($address -ceq 'module.network.aws_sns_topic_subscription.soar' -and
            ($after['protocol'] -cne 'email' -or $after['endpoint'] -cne 'dashnotcrash@gmail.com')) {
            throw "Unexpected SOAR notification subscription: $address"
        }
        if ($address -ceq 'module.network.aws_sns_topic.soar' -and $after['name'] -cne "$project-soar-notifications") {
            throw "Unexpected SOAR notification topic: $address"
        }
    }
}

if ($PSCmdlet.ParameterSetName -eq 'State') {
    $state = Get-Content -Encoding UTF8 -Raw -LiteralPath $StatePath | ConvertFrom-Cs2Json -AsHashtable
    if ($state['version'] -ne 4 -or !$state['lineage'] -or $state['resources'] -isnot [array]) {
        throw 'Expected a Terraform v4 state snapshot with a lineage and resource list.'
    }
    foreach ($resource in $state['resources']) {
        $namespace = if ($resource['mode'] -ceq 'data') { 'data.' } else { '' }
        $base = "$($resource['module']).$namespace$($resource['type']).$($resource['name'])"
        $provider = [regex]::Match($resource['provider'], '\Aprovider\["([^"]+)"\]\z')
        if (!$provider.Success -or $resource['instances'] -isnot [array]) {
            throw "Unexpected state provider or instances: $base"
        }
        foreach ($instance in $resource['instances']) {
            if ($instance['deposed']) {
                $active = @($resource['instances'] | Where-Object { !$_['deposed'] })
                $stage = @($state['resources'] | Where-Object {
                    $_['module'] -ceq 'module.a1' -and
                    $_['type'] -ceq 'aws_api_gateway_stage' -and
                    $_['name'] -ceq 'mock'
                })
                if ($base -cne 'module.a1.aws_api_gateway_deployment.mock' -or
                    $instance['attributes']['id'] -cne 'pj5dlg' -or
                    $instance['attributes']['rest_api_id'] -cne '1rxz3t85f1' -or
                    $active.Count -ne 1 -or
                    $active[0]['attributes']['id'] -cne 's3272t' -or
                    $stage.Count -ne 1 -or
                    $stage[0]['instances'].Count -ne 1 -or
                    $stage[0]['instances'][0]['attributes']['deployment_id'] -cne 's3272t') {
                    throw "Deposed state instance requires review: $base"
                }
            }
            if (!$instance.Contains('attributes')) { throw "Missing state instance attributes: $base" }
            $address = $base
            if ($instance.Contains('index_key')) {
                $index = ConvertTo-Json -InputObject $instance['index_key'] -Compress
                $address += "[$index]"
            }
            Assert-Resource @{
                address = $address; mode = $resource['mode']; provider_name = $provider.Groups[1].Value
                change = @{ actions = @('no-op'); before = $instance['attributes'] }
            }
        }
    }
} else {
    $plan = ConvertFrom-Cs2Json -InputObject $PlanJson -AsHashtable
    $variables = $plan['variables']
    if ($variables['aws_account_id']['value'] -isnot [string] -or $variables['aws_region']['value'] -isnot [string] -or
        $variables['aws_account_id']['value'] -cne $Account -or $variables['aws_region']['value'] -cne $Region) {
        throw 'The plan targets another AWS account or region.'
    }
    if ($plan['complete'] -isnot [bool] -or !$plan['complete'] -or $plan['errored'] -or $plan['action_invocations']) {
        throw 'The plan is incomplete, errored, or contains action invocations.'
    }
    foreach ($field in 'resource_changes', 'resource_drift') {
        if ($plan.Contains($field) -and $plan[$field] -isnot [array]) { throw "Invalid Terraform plan field: $field" }
        foreach ($item in $plan[$field]) { Assert-Resource $item -CheckBoundary:($field -ceq 'resource_changes') }
    }
}
Write-Host 'CS2 deployment scope verified.'
