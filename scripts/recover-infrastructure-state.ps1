function Get-Cs2RecoveryJson([string]$Tool, [string[]]$Arguments) {
    (Invoke-Native $Tool $Arguments) -join "`n" | ConvertFrom-Json -AsHashtable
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
        if ($resources.Count -ne 1) { throw "Recovery requires exactly one state resource for $($spec.Type)." }
        foreach ($key in $spec.Keys) {
            $address = '{0}.{1}.{2}["{3}"]' -f $spec.Module,$spec.Type,$spec.Name,$key
            $entries = @($resources[0]['instances'] | Where-Object { $_['index_key'] -ceq $key -and !$_['deposed'] })
            if ($entries.Count -ne 1) { throw "Recovery requires exactly one active state instance for $address." }
            $instance = $entries[0]
            $attributes = $instance['attributes']
            $id = $attributes['id']
            $name = "innovatech-cs2-$key"
            if ($attributes['tags_all']['Project'] -cne 'innovatech-cs2' -or
                ($spec.Type -ceq 'aws_instance' -and $id -cnotmatch '^i-[a-f0-9]{17}$') -or
                ($spec.Type -ceq 'aws_lambda_function' -and $id -cne $name)) {
                throw "Recovery refused an unexpected state identity for $address."
            }
            @{ Address = $address; Id = $id; Type = $spec.Type; Tainted = $instance['status'] -ceq 'tainted' }
        }
    }
}

function Get-Cs2MatchingPlanChange($Plan, $Resource) {
    if ($Plan['complete'] -isnot [bool] -or !$Plan['complete'] -or $Plan['errored'] -or $Plan['action_invocations']) {
        throw 'The recovery plan is incomplete, errored, or includes action invocations.'
    }
    $entries = @($Plan['resource_changes'] | Where-Object { $_['address'] -ceq $Resource.Address -and !$_['deposed'] })
    if ($entries.Count -ne 1) { throw 'Expected exactly one active entry in the full Terraform plan.' }
    $entry = $entries[0]
    $change = $entry['change']
    if ($entry['mode'] -cne 'managed' -or $entry['provider_name'] -cne 'registry.terraform.io/hashicorp/aws' -or
        $entry.Contains('previous_address') -or $change.Contains('importing') -or
        $change['actions'].Count -ne 1 -or $change['actions'][0] -cne 'no-op' -or
        $change['before']['id'] -cne $Resource.Id -or $change['after']['id'] -cne $Resource.Id) {
        $paths = $change['replace_paths'] | ForEach-Object { $_ -join '.' }
        throw "Terraform does not match the existing resource. Actions: $($change['actions'] -join ', '). Replacement paths: $($paths -join ', ')."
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
        if (!$function -or !$live['Tags'] -or $function['FunctionArn'] -cne $arn -or
            $live['Tags']['Project'] -cne 'innovatech-cs2' -or
            $function['State'] -cne 'Active' -or $function['LastUpdateStatus'] -cne 'Successful' -or
            ($function['Environment'] -and $function['Environment']['Error']) -or
            !$Expected['source_code_hash'] -or $function['CodeSha256'] -cne $Expected['source_code_hash']) {
            throw 'Lambda identity, health, or deployed code hash could not be verified.'
        }
    } else {
        $instance = Get-Cs2RecoveryJson 'aws' @('ec2','describe-instances','--instance-ids',$id,'--region',$Region,
            '--query','Reservations[0].Instances[0]','--output','json')
        $ownership = @($instance['Tags'] | Where-Object { $_['Key'] -ceq 'Project' -and $_['Value'] -ceq 'innovatech-cs2' })
        if (!$instance -or $instance['InstanceId'] -cne $id -or
            $instance['State']['Name'] -cne 'running' -or $ownership.Count -ne 1) {
            throw 'The EC2 instance is missing, stopped, or has unexpected ownership.'
        }
        $status = Get-Cs2RecoveryJson 'aws' @('ec2','describe-instance-status','--instance-ids',$id,
            '--include-all-instances','--region',$Region,'--query','InstanceStatuses[0]','--output','json')
        if (!$status -or $status['InstanceId'] -cne $id -or $status['InstanceStatus']['Status'] -cne 'ok' -or
            $status['SystemStatus']['Status'] -cne 'ok' -or
            ($status['AttachedEbsStatus'] -and $status['AttachedEbsStatus']['Status'] -cne 'ok')) {
            throw 'EC2 system, instance, or attached EBS status could not be verified.'
        }
    }
}

function Repair-Cs2State(
    [string]$State, [string]$RunDir, [string]$Region, [string[]]$Tf, [string[]]$InitArgs,
    [string[]]$PlanArgs, [string]$BackendArg
) {
    $originalHash = (Get-FileHash -LiteralPath $State).Hash
    $snapshot = Get-Content -Raw -LiteralPath $State | ConvertFrom-Json -AsHashtable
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
        Invoke-Native 'terraform' ($PlanArgs + "-out=$candidatePlan") | Out-Host
        $comparison = Get-Cs2RecoveryJson 'terraform' ($Tf + @('show','-json',$candidatePlan))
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
            $blocked += $resource.Address
            Write-Warning "Recovery could not verify $($resource.Address): $($_.Exception.Message)"
        }
    }
    if ($verified) {
        if ((Get-FileHash -LiteralPath $State).Hash -cne $originalHash) {
            throw 'Production state changed during recovery verification.'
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
    if ($Recovery.Blocked) { throw "Recovery stopped before Apply. Unverified resources: $($Recovery.Blocked -join ', ')." }
    foreach ($resource in $Recovery.Resources) { $null = Get-Cs2MatchingPlanChange $Plan $resource }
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
