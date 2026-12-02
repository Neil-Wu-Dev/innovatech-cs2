. (Join-Path $PSScriptRoot 'powershell-compat.ps1')
function Get-Cs2RecoveryJson([string]$Tool, [string[]]$Arguments) {
    if ($Tool -cne 'aws') {
        return (Invoke-Native $Tool $Arguments) -join "`n" | ConvertFrom-Cs2Json -AsHashtable
    }
    $output = & aws @Arguments 2>&1
    if ($LASTEXITCODE -eq 0) { return ($output -join "`n") | ConvertFrom-Cs2Json -AsHashtable }
    $operation = "$($Arguments[0]) $($Arguments[1])"
    $message = $output -join "`n"
    $code = [regex]::Match($message, 'An error occurred \(([\w.-]+)\)').Groups[1].Value
    switch -Regex ($code) {
        '^(UnauthorizedOperation|AccessDenied|AccessDeniedException|ForbiddenException|Client\.UnauthorizedOperation)$' {
            Stop-Cs2Recovery 'AwsAccessDenied' "$operation was denied ($code)."
        }
        '^(InvalidInstanceID\.NotFound|InvalidAllocationID\.NotFound|WAFNonexistentItemException|ResourceNotFoundException|NotFoundException)$' {
            Stop-Cs2Recovery 'ResourceMissing' "$operation could not find the resource ($code)."
        }
        '^(Throttl\w*|TooManyRequestsException|RequestLimitExceeded|ServiceUnavailable\w*|Internal\w*|RequestTimeout\w*)$' {
            Stop-Cs2Recovery 'AwsTemporaryError' "$operation failed after SDK retries ($code)."
        }
    }
    if ($message -match 'timed out|could not connect to the endpoint|connection reset') {
        Stop-Cs2Recovery 'AwsTemporaryError' "$operation could not reach AWS."
    }
    Stop-Cs2Recovery 'AwsApiError' "$operation failed (exit $LASTEXITCODE, AWS code: $code)."
}

function Stop-Cs2Recovery([string]$Category, [string]$Message) {
    $errorRecord = [InvalidOperationException]::new($Message)
    $errorRecord.Data['RecoveryCategory'] = $Category
    throw $errorRecord
}

function Get-Cs2RecoveryFailure($ErrorRecord) {
    $category = $ErrorRecord.Exception.Data['RecoveryCategory']
    if (!$category) { $category = 'VerificationError' }
    "[$category] $($ErrorRecord.Exception.Message)"
}

function Invoke-Cs2ComparisonPlan([string[]]$Arguments) {
    $output = & terraform @Arguments 2>&1
    $exitCode = $LASTEXITCODE
    $output | Out-Host
    if ($exitCode -eq 0) { return }
    $diagnostic = $output -join "`n"
    if ($diagnostic -match 'api error (UnauthorizedOperation|AccessDenied\w*|ForbiddenException)') {
        Stop-Cs2Recovery 'AwsAccessDenied' 'Terraform refresh was denied. See the provider diagnostic for the AWS API.'
    }
    if ($diagnostic -match 'api error (Throttl\w*|RequestLimitExceeded|ServiceUnavailable\w*|Internal\w*|RequestTimeout\w*)|context deadline exceeded') {
        Stop-Cs2Recovery 'AwsTemporaryError' 'Terraform refresh failed after provider retries.'
    }
    Stop-Cs2Recovery 'TerraformPlanFailed' "The temporary-state Terraform plan exited with code $exitCode."
}

function Get-Cs2RecoveryResources([System.Collections.IDictionary]$Snapshot) {
    $hosts = @('gateway','monitoring','soar')
    $functions = @('block-ip','event-processor','unblock-ip')
    foreach ($spec in @(
        @{ Module = 'module.network'; Type = 'aws_instance'; Name = 'host'; Keys = $hosts }
        @{ Module = 'module.a1'; Type = 'aws_lambda_function'; Name = 'a1'; Keys = $functions }
    )) {
        $resources = @($Snapshot['resources'] | Where-Object {
            $_['module'] -ceq $spec.Module -and $_['mode'] -ceq 'managed' -and
            $_['type'] -ceq $spec.Type -and $_['name'] -ceq $spec.Name
        })
        if ($resources.Count -ne 1) { Stop-Cs2Recovery 'StateMismatch' "Expected exactly one state resource for $($spec.Type)." }
        foreach ($key in $spec.Keys) {
            $address = '{0}.{1}.{2}["{3}"]' -f $spec.Module,$spec.Type,$spec.Name,$key
            $entries = @($resources[0]['instances'] | Where-Object { $_['index_key'] -ceq $key -and !$_['deposed'] })
            if ($entries.Count -ne 1) { Stop-Cs2Recovery 'StateMismatch' "Expected exactly one active state instance for $address." }
            $instance = $entries[0]
            $attributes = $instance['attributes']
            $id = $attributes['id']
            $name = "innovatech-cs2-$key"
            if ($attributes['tags_all']['Project'] -cne 'innovatech-cs2' -or
                ($spec.Type -ceq 'aws_instance' -and $id -cnotmatch '^i-[a-f0-9]{17}$') -or
                ($spec.Type -ceq 'aws_lambda_function' -and $id -cne $name)) {
                Stop-Cs2Recovery 'StateMismatch' "Unexpected identity in state for $address."
            }
            @{ Address = $address; Id = $id; Type = $spec.Type; Tainted = $instance['status'] -ceq 'tainted' }
        }
    }
    foreach ($spec in @(
        @{ Module = 'module.network'; Type = 'aws_eip'; Name = 'gateway' }
        @{ Module = 'module.a1'; Type = 'aws_wafv2_web_acl_association'; Name = 'mock' }
    )) {
        $entries = @($Snapshot['resources'] | Where-Object {
            $_['module'] -ceq $spec.Module -and $_['mode'] -ceq 'managed' -and
            $_['type'] -ceq $spec.Type -and $_['name'] -ceq $spec.Name
        } | ForEach-Object { $_['instances'] })
        if (!$entries) { continue }
        $address = "$($spec.Module).$($spec.Type).$($spec.Name)"
        if ($entries.Count -ne 1 -or $entries[0]['deposed'] -or $entries[0].Contains('index_key')) {
            Stop-Cs2Recovery 'StateMismatch' "Expected one active state instance for $address."
        }
        $attributes = $entries[0]['attributes']
        $id = $attributes['id']
        if ($spec.Type -ceq 'aws_eip') {
            if ($id -cnotmatch '^eipalloc-[a-f0-9]{17}$' -or
                $attributes['tags_all']['Project'] -cne 'innovatech-cs2') {
                Stop-Cs2Recovery 'StateMismatch' 'Unexpected Gateway EIP identity or ownership in state.'
            }
        } elseif ($attributes['resource_arn'] -cne 'arn:aws:apigateway:eu-west-1::/restapis/1rxz3t85f1/stages/cs2' -or
            $attributes['web_acl_arn'] -cnotmatch '^arn:aws:wafv2:eu-west-1:228755392058:regional/webacl/innovatech-cs2-mock/[a-f0-9-]{36}$' -or
            $id -cne "$($attributes['web_acl_arn']),$($attributes['resource_arn'])") {
            Stop-Cs2Recovery 'StateMismatch' 'Unexpected WAF ACL or stage identity in state.'
        }
        @{ Address = $address; Id = $id; Type = $spec.Type; Tainted = $entries[0]['status'] -ceq 'tainted' }
    }
}

function Get-Cs2MatchingPlanChange($Plan, $Resource) {
    if ($Plan['complete'] -isnot [bool] -or !$Plan['complete'] -or $Plan['errored'] -or $Plan['action_invocations']) {
        throw 'The recovery plan is incomplete, errored, or includes action invocations.'
    }
    $entries = @($Plan['resource_changes'] | Where-Object { $_['address'] -ceq $Resource.Address -and !$_['deposed'] })
    if ($entries.Count -ne 1) { Stop-Cs2Recovery 'StateMismatch' 'Expected exactly one active entry in the full Terraform plan.' }
    $entry = $entries[0]
    $change = $entry['change']
    if ($entry['mode'] -cne 'managed' -or $entry['provider_name'] -cne 'registry.terraform.io/hashicorp/aws' -or
        $entry.Contains('previous_address') -or $change.Contains('importing')) {
        Stop-Cs2Recovery 'StateMismatch' 'The provider, mode, or state address changed.'
    }
    if ($change['actions'][0] -ceq 'create' -and !$change['before']) {
        Stop-Cs2Recovery 'ResourceMissing' 'Terraform refresh did not find the existing resource.'
    }
    if ($change['before']['id'] -cne $Resource.Id) {
        Stop-Cs2Recovery 'StateMismatch' 'The refreshed resource ID differs from the original state.'
    }
    if ($change['actions'].Count -ne 1 -or $change['actions'][0] -cne 'no-op' -or $change['after']['id'] -cne $Resource.Id) {
        $paths = $change['replace_paths'] | ForEach-Object { $_ -join '.' }
        Stop-Cs2Recovery 'ConfigurationMismatch' "Actions: $($change['actions'] -join ', '). Replacement paths: $($paths -join ', ')."
    }
    $change['after']
}

function Assert-Cs2ResourceHealthy($Resource, $Expected, [string]$Region) {
    $id = $Resource.Id
    if ($Resource.Type -ceq 'aws_lambda_function') {
        $live = Get-Cs2RecoveryJson 'aws' @('lambda','get-function','--function-name',$id,'--region',$Region,
            '--query','{Configuration:Configuration,Tags:Tags}','--output','json')
        $function = $live['Configuration']
        $arn = "arn:aws:lambda:${Region}:228755392058:function:$id"
        if (!$function) { Stop-Cs2Recovery 'ResourceMissing' 'Lambda did not return a function.' }
        if (!$live['Tags'] -or $function['FunctionArn'] -cne $arn -or $live['Tags']['Project'] -cne 'innovatech-cs2') {
            Stop-Cs2Recovery 'StateMismatch' 'Lambda identity or project tag differs from state.'
        }
        if ($function['State'] -cne 'Active' -or $function['LastUpdateStatus'] -cne 'Successful' -or
            ($function['Environment'] -and $function['Environment']['Error'])) {
            Stop-Cs2Recovery 'ResourceUnhealthy' 'Lambda must be Active with a successful update and readable environment.'
        }
        if (!$Expected['source_code_hash'] -or $function['CodeSha256'] -cne $Expected['source_code_hash']) {
            Stop-Cs2Recovery 'ConfigurationMismatch' 'The deployed Lambda code hash differs from Terraform.'
        }
    } elseif ($Resource.Type -ceq 'aws_eip') {
        $address = Get-Cs2RecoveryJson 'aws' @('ec2','describe-addresses','--allocation-ids',$id,
            '--region',$Region,'--query','Addresses[0]','--output','json')
        if (!$address) { Stop-Cs2Recovery 'ResourceMissing' 'The Gateway EIP allocation is missing.' }
        $ownership = @($address['Tags'] | Where-Object { $_['Key'] -ceq 'Project' -and $_['Value'] -ceq 'innovatech-cs2' })
        if ($address['AllocationId'] -cne $id -or $ownership.Count -ne 1) {
            Stop-Cs2Recovery 'StateMismatch' 'Gateway EIP identity or ownership differs from state.'
        }
        if (!$address['AssociationId'] -or $address['AssociationId'] -cne $Expected['association_id'] -or
            !$Expected['instance'] -or $address['InstanceId'] -cne $Expected['instance'] -or
            !$Expected['network_interface'] -or $address['NetworkInterfaceId'] -cne $Expected['network_interface'] -or
            $address['PublicIp'] -cne $Expected['public_ip']) {
            Stop-Cs2Recovery 'ConfigurationMismatch' 'Gateway EIP is not attached to the expected instance and interface as planned.'
        }
    } elseif ($Resource.Type -ceq 'aws_wafv2_web_acl_association') {
        if ($id -cne "$($Expected['web_acl_arn']),$($Expected['resource_arn'])") {
            Stop-Cs2Recovery 'ConfigurationMismatch' 'The refreshed WAF association targets a different ACL or stage.'
        }
        $association = Get-Cs2RecoveryJson 'aws' @('wafv2','get-web-acl-for-resource','--resource-arn',$Expected['resource_arn'],
            '--region',$Region,'--output','json')
        if (!$association['WebACL']) { Stop-Cs2Recovery 'ResourceMissing' 'The CS2 stage has no live WAF association.' }
        if ($association['WebACL']['ARN'] -cne $Expected['web_acl_arn']) {
            Stop-Cs2Recovery 'ConfigurationMismatch' 'The CS2 stage is associated with a different WebACL.'
        }
    } else {
        $instance = Get-Cs2RecoveryJson 'aws' @('ec2','describe-instances','--instance-ids',$id,'--region',$Region,
            '--query','Reservations[0].Instances[0]','--output','json')
        if (!$instance) { Stop-Cs2Recovery 'ResourceMissing' 'DescribeInstances returned no matching instance.' }
        $ownership = @($instance['Tags'] | Where-Object { $_['Key'] -ceq 'Project' -and $_['Value'] -ceq 'innovatech-cs2' })
        if ($instance['InstanceId'] -cne $id -or $ownership.Count -ne 1) {
            Stop-Cs2Recovery 'StateMismatch' 'EC2 identity or project tag differs from state.'
        }
        if ($instance['State']['Name'] -ceq 'terminated') {
            Stop-Cs2Recovery 'ResourceMissing' 'The existing EC2 instance is terminated.'
        }
        if ($instance['State']['Name'] -cne 'running') {
            Stop-Cs2Recovery 'ResourceUnhealthy' "EC2 is $($instance['State']['Name'])."
        }
        if ($instance['InstanceType'] -cne $Expected['instance_type'] -or
            $instance['SubnetId'] -cne $Expected['subnet_id'] -or
            $instance['PrivateIpAddress'] -cne $Expected['private_ip']) {
            Stop-Cs2Recovery 'ConfigurationMismatch' 'EC2 instance type, subnet, or private IP differs from the refreshed plan.'
        }
        try {
            $status = Get-Cs2RecoveryJson 'aws' @('ec2','describe-instance-status','--instance-ids',$id,
                '--include-all-instances','--region',$Region,'--query','InstanceStatuses[0]','--output','json')
        } catch {
            if ($_.Exception.Data['RecoveryCategory'] -ceq 'AwsAccessDenied') {
                Stop-Cs2Recovery 'AwsAccessDenied' 'EC2 is running and the refreshed plan matches. ec2:DescribeInstanceStatus is denied, so health is unconfirmed.'
            }
            throw
        }
        if (!$status) { Stop-Cs2Recovery 'AwsTemporaryError' 'EC2 has not returned instance status yet.' }
        if ($status['InstanceId'] -cne $id) { Stop-Cs2Recovery 'StateMismatch' 'EC2 status returned a different instance ID.' }
        if ($status['InstanceStatus']['Status'] -cne 'ok' -or
            $status['SystemStatus']['Status'] -cne 'ok' -or
            ($status['AttachedEbsStatus'] -and $status['AttachedEbsStatus']['Status'] -cne 'ok')) {
            Stop-Cs2Recovery 'ResourceUnhealthy' 'EC2 system, instance, or attached EBS status is not ok.'
        }
    }
}

function Assert-Cs2GatewayTopology($Plan, $Resources) {
    $eip = $Resources | Where-Object Address -CEQ 'module.network.aws_eip.gateway'
    if (!$eip) { return }
    $gateway = $Resources | Where-Object Address -CEQ 'module.network.aws_instance.host["gateway"]'
    $instance = Get-Cs2MatchingPlanChange $Plan $gateway
    $allocation = Get-Cs2MatchingPlanChange $Plan $eip
    $eni = $instance['primary_network_interface_id']
    if (!$eni -or !$allocation['public_ip'] -or !$allocation['association_id'] -or
        $allocation['instance'] -cne $gateway.Id -or $allocation['network_interface'] -cne $eni -or
        $instance['public_ip'] -cne $allocation['public_ip']) {
        Stop-Cs2Recovery 'ConfigurationMismatch' 'The refreshed plan does not preserve the Gateway public IP and its EIP association on the primary interface.'
    }

    foreach ($address in 'module.network.aws_subnet.host["gateway"]',
        'module.network.aws_route.private["monitoring"]','module.network.aws_route.private["soar"]',
        'module.network.aws_route.vpn["monitoring"]','module.network.aws_route.vpn["soar"]') {
        $entries = @($Plan['resource_changes'] | Where-Object { $_['address'] -ceq $address -and !$_['deposed'] })
        if ($entries.Count -ne 1 -or !$entries[0]['change']['before']['id']) {
            Stop-Cs2Recovery 'StateMismatch' "Missing existing network entry: $address."
        }
        $expected = Get-Cs2MatchingPlanChange $Plan @{ Address = $address; Id = $entries[0]['change']['before']['id'] }
        if ($address -clike '*.aws_subnet.*') {
            if ($expected['id'] -cne $instance['subnet_id'] -or $expected['map_public_ip_on_launch'] -ne $false) {
                Stop-Cs2Recovery 'ConfigurationMismatch' 'The Gateway subnet must disable automatic public IP assignment.'
            }
        } elseif ($expected['network_interface_id'] -cne $eni) {
            Stop-Cs2Recovery 'ConfigurationMismatch' "$address does not use the preserved Gateway interface."
        }
    }
}

function Repair-Cs2State(
    [string]$State, [string]$RunDir, [string]$Region, [string[]]$Tf, [string[]]$InitArgs,
    [string[]]$PlanArgs, [string]$BackendArg
) {
    $originalHash = (Get-FileHash -LiteralPath $State).Hash
    $snapshot = Get-Content -Encoding UTF8 -Raw -LiteralPath $State | ConvertFrom-Cs2Json -AsHashtable
    $resources = @(Get-Cs2RecoveryResources $snapshot)
    $tainted = @($resources | Where-Object Tainted)
    if (!$tainted) { return @{ Resources = $resources; Blocked = @() } }

    $candidate = Join-Path $RunDir 'recovery-candidate.tfstate'
    $candidatePlan = Join-Path $RunDir 'recovery-candidate.tfplan'
    [IO.File]::Copy($State, $candidate)
    Write-Host 'Checking full Terraform plan against a temporary state copy. This plan will never be applied.'
    try {
        Invoke-Native 'terraform' ($InitArgs + "-backend-config=path=$($candidate.Replace('\','/'))") | Out-Host
        foreach ($resource in $tainted) {
            Invoke-Native 'terraform' ($Tf + @('untaint','-lock-timeout=2m',$resource.Address)) | Out-Null
        }
        Invoke-Cs2ComparisonPlan ($PlanArgs + "-out=$candidatePlan")
        $comparison = Get-Cs2RecoveryJson 'terraform' ($Tf + @('show','-json',$candidatePlan))
    } catch {
        throw "Recovery comparison failed. $(Get-Cs2RecoveryFailure $_)"
    } finally {
        Invoke-Native 'terraform' ($InitArgs + $BackendArg) | Out-Host
    }

    $verified = @()
    $blocked = @()
    foreach ($resource in $resources) {
        try {
            $expected = Get-Cs2MatchingPlanChange $comparison $resource
            Assert-Cs2ResourceHealthy $resource $expected $Region
            Write-Host "Recovery verified $($resource.Address)."
            if ($resource.Tainted) { $verified += $resource }
        } catch {
            $blocked += "$($resource.Address) $(Get-Cs2RecoveryFailure $_)"
            Write-Warning $blocked[-1]
        }
    }
    if (!$blocked) { Assert-Cs2GatewayTopology $comparison $resources }
    if ($verified -and !$blocked) {
        if ((Get-FileHash -LiteralPath $State).Hash -cne $originalHash) {
            Stop-Cs2Recovery 'StateMismatch' 'Production state changed during recovery verification.'
        }
        $backup = "$State.recovery-$([guid]::NewGuid().ToString('N')).bak"
        [IO.File]::Copy($State, $backup)
        if ((Get-FileHash -LiteralPath $backup).Hash -cne $originalHash) { throw 'Recovery state backup verification failed.' }
        Write-Host "Saved recovery state backup: $backup"
        foreach ($resource in $verified) {
            Invoke-Native 'terraform' ($Tf + @('untaint','-lock-timeout=2m',$resource.Address)) | Out-Host
        }
    }
    return @{ Resources = $resources; Blocked = $blocked }
}

function Assert-Cs2RecoveryPlan($Plan, $Recovery, [string]$Region) {
    if ($Recovery.Blocked) { throw "Recovery stopped before Apply.`n$($Recovery.Blocked -join "`n")" }
    foreach ($resource in $Recovery.Resources) { $null = Get-Cs2MatchingPlanChange $Plan $resource }
    Assert-Cs2GatewayTopology $Plan $Recovery.Resources
    $destructive = @($Plan['resource_changes'] | Where-Object { $_['change']['actions'] -ccontains 'delete' })
    if (!$destructive) { return $false }
    $old = $destructive[0]
    if ($destructive.Count -ne 1 -or $old['address'] -cne 'module.a1.aws_api_gateway_deployment.mock' -or
        !$old['deposed'] -or $old['change']['actions'].Count -ne 1 -or
        $old['change']['before']['id'] -cne 'pj5dlg' -or $old['change']['before']['rest_api_id'] -cne '1rxz3t85f1') {
        throw 'Recovery does not permit deletion or replacement beyond the known deposed API deployment.'
    }
    $stages = Get-Cs2RecoveryJson 'aws' @('apigateway','get-stages','--rest-api-id','1rxz3t85f1',
        '--region',$Region,'--output','json')
    if (!$stages -or $stages['item'] -isnot [array]) { throw 'API Gateway did not return a stage list.' }
    $active = @($stages['item'] | Where-Object { $_['stageName'] -ceq 'cs2' -and $_['deploymentId'] -ceq 's3272t' })
    $references = @($stages['item'] | Where-Object {
        $_['deploymentId'] -ceq 'pj5dlg' -or ($_['canarySettings'] -and $_['canarySettings']['deploymentId'] -ceq 'pj5dlg')
    })
    if ($active.Count -ne 1 -or $references.Count -ne 0) {
        throw 'Recovery cannot prove that the old deployment pj5dlg is unused by every API Gateway stage and canary.'
    }
    Write-Host 'Recovery verified that the old deployment pj5dlg is unused.'
    return $true
}

function Assert-Cs2OldApiDeploymentRemoved([string]$Region) {
    $deployments = Get-Cs2RecoveryJson 'aws' @('apigateway','get-deployments','--rest-api-id','1rxz3t85f1',
        '--region',$Region,'--output','json')
    if (!$deployments -or $deployments['items'] -isnot [array] -or
        @($deployments['items'] | Where-Object { $_['id'] -ceq 's3272t' }).Count -ne 1 -or
        @($deployments['items'] | Where-Object { $_['id'] -ceq 'pj5dlg' }).Count -ne 0) {
        throw 'Post-Apply verification could not confirm removal of pj5dlg while preserving s3272t.'
    }
    Write-Host 'Verified that API Gateway retained deployment s3272t and removed pj5dlg.'
}
