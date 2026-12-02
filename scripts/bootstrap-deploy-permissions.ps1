#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Managed','Inline')][string]$Mode = 'Managed',
    [string]$InlinePolicyName,
    [switch]$Apply,
    [switch]$PrintPolicy
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'powershell-compat.ps1')
$account = '228755392058'
$region = 'eu-west-1'
$role = 'innovatech-cs2-github-deploy'
$managedName = "$role-read"
$managedArn = "arn:aws:iam::${account}:policy/$managedName"
$notificationBoundary = 'innovatech-cs2-soar-sns-boundary'
$notificationBoundaryArn = "arn:aws:iam::${account}:policy/$notificationBoundary"
$policyDir = Join-Path $PSScriptRoot '../terraform/policies'
$read = Get-Content -Encoding UTF8 -Raw -LiteralPath (Join-Path $policyDir 'github-deploy-read.json') | ConvertFrom-Cs2Json -AsHashtable
$write = Get-Content -Encoding UTF8 -Raw -LiteralPath (Join-Path $policyDir 'github-deploy.json') | ConvertFrom-Cs2Json -AsHashtable

function ConvertTo-Cs2PolicyJson($Policy) { ConvertTo-Json -InputObject $Policy -Compress -Depth 40 }

function Merge-Cs2InlinePolicy {
    $iamFence = @($write.Statement | Where-Object { $_.Action -ceq 'iam:*' -and $_.Effect -ceq 'Deny' -and !$_['Condition'] })
    $regionFence = @($write.Statement | Where-Object {
        $_.Effect -ceq 'Deny' -and $_['Resource'] -ceq '*' -and $_.Action -ccontains 'ec2:*' -and $_.Action -ccontains 'logs:*' -and
        (ConvertTo-Cs2PolicyJson $_['Condition']) -ceq '{"StringNotEquals":{"aws:RequestedRegion":"eu-west-1"}}'
    })
    $merged = [ordered]@{}
    foreach ($rule in @($write.Statement) + @($read.Statement)) {
        if ($rule.Effect -ceq 'Deny') { $rule; continue }
        $actions = @($rule.Action)
        $scope = [ordered]@{ Effect = $rule.Effect; Resource = $rule.Resource }
        if ($rule['Condition']) { $scope.Condition = $rule['Condition'] }
        if ($iamFence.Count -eq 1 -and $actions -ccontains 'iam:GetRole' -and
            !($actions | Where-Object { $_ -cnotmatch '^iam:(Get|List)' }) -and
            !(Compare-Object @($rule.Resource) @($iamFence[0].NotResource) -CaseSensitive)) {
            # The explicit IAM deny restricts these reads to the same execution roles.
            $scope.Resource = '*'
        }
        if ($regionFence.Count -eq 1 -and $rule.Resource -ceq '*' -and
            (ConvertTo-Cs2PolicyJson $rule['Condition']) -ceq '{"StringEquals":{"aws:RequestedRegion":"eu-west-1"}}' -and
            !($actions | Where-Object { $_ -cnotmatch '^(ec2|logs):' })) {
            # The unconditional cross-region deny applies to every action in this grant.
            $scope.Remove('Condition')
        }
        $key = ConvertTo-Cs2PolicyJson $scope
        if ($merged.Contains($key)) { $merged[$key].Action = @($merged[$key].Action) + $actions }
        else { $scope.Action = $rule.Action; $merged[$key] = $scope }
    }
    $merged.Values
}

$readJson = ConvertTo-Cs2PolicyJson $read
$inlineJson = ConvertTo-Cs2PolicyJson $write
$fallbackJson = ConvertTo-Cs2PolicyJson @{ Version = '2012-10-17'; Statement = @(Merge-Cs2InlinePolicy) }
if ($readJson.Length -gt 6144 -or $inlineJson.Length -gt 10240 -or ($Mode -ceq 'Inline' -and $fallbackJson.Length -gt 10240)) {
    throw "Policy capacity exceeded. Managed read: $($readJson.Length); inline write: $($inlineJson.Length); inline fallback: $($fallbackJson.Length)."
}
if ($Mode -ceq 'Inline') { $inlineJson = $fallbackJson }
if ($PrintPolicy) {
    if ($Apply) { throw 'Printing and applying require separate runs.' }
    $inlineJson
    return
}
Write-Host "Managed read: $($readJson.Length)/6144. Selected inline: $($inlineJson.Length)/10240. Inline fallback: $($fallbackJson.Length)/10240."
if (!$Apply) { return }

$env:AWS_IGNORE_CONFIGURED_ENDPOINT_URLS = 'true'
$env:AWS_EC2_METADATA_DISABLED = 'true'
$PSNativeCommandUseErrorActionPreference = $false
function Invoke-Cs2BootstrapAws([string[]]$Arguments, [switch]$AllowMissing) {
    $response = & aws @Arguments --region $region --no-cli-pager --output json 2>&1
    $raw = $response -join "`n"
    if ($LASTEXITCODE -ne 0) {
        if ($AllowMissing -and $raw -match '\(NoSuchEntity\)') { return }
        throw "AWS $($Arguments[0]) $($Arguments[1]) failed: $raw"
    }
    if ($raw) { $raw | ConvertFrom-Cs2Json -AsHashtable }
}

$identity = Invoke-Cs2BootstrapAws @('sts','get-caller-identity')
if ($identity.Account -cne $account -or $identity.Arn -cmatch '^arn:aws:(sts|iam)::228755392058:(assumed-role|role)/innovatech-cs2-(github-deploy|block-ip|event-processor|unblock-ip|scheduler|soar-sns)(/|$)') {
    throw 'Use an independently authorized identity in the CS2 account.'
}
Write-Host "Bootstrap principal: $($identity.Arn)"
$existing = Invoke-Cs2BootstrapAws @('iam','list-role-policies','--role-name',$role)
if (!$InlinePolicyName) {
    if ($existing.PolicyNames.Count -ne 1) { throw 'Pass the existing inline policy name when the role does not have exactly one.' }
    $InlinePolicyName = $existing.PolicyNames[0]
}
if ($existing.PolicyNames -cnotcontains $InlinePolicyName) { throw 'The target inline policy must already exist.' }
$otherSize = 0
foreach ($name in $existing.PolicyNames) {
    if ($name -ceq $InlinePolicyName) { continue }
    $other = Invoke-Cs2BootstrapAws @('iam','get-role-policy','--role-name',$role,'--policy-name',$name)
    $otherSize += (ConvertTo-Cs2PolicyJson $other.PolicyDocument).Length
}
if ($inlineJson.Length + $otherSize -gt 10240) { throw 'The role would exceed the aggregate IAM inline quota.' }

$file = New-TemporaryFile
try {
    $boundaryPath = Join-Path $policyDir 'soar-sns-boundary.json'
    $boundary = Invoke-Cs2BootstrapAws @('iam','get-policy','--policy-arn',$notificationBoundaryArn) -AllowMissing
    if (!$boundary) {
        $null = Invoke-Cs2BootstrapAws @('iam','create-policy','--policy-name',$notificationBoundary,
            '--policy-document',"file://$((Resolve-Path -LiteralPath $boundaryPath).Path)")
    } else {
        $version = Invoke-Cs2BootstrapAws @('iam','get-policy-version','--policy-arn',$notificationBoundaryArn,
            '--version-id',$boundary.Policy.DefaultVersionId)
        $document = $version.PolicyVersion.Document
        $statement = @($document.Statement)
        if ($document.Version -cne '2012-10-17' -or $statement.Count -ne 1 -or $statement[0].Count -ne 3 -or
            $statement[0].Effect -cne 'Allow' -or $statement[0].Action -cne 'sns:Publish' -or
            $statement[0].Resource -cne "arn:aws:sns:${region}:${account}:innovatech-cs2-soar-notifications") {
            throw 'The existing SOAR SNS permissions boundary does not match the reviewed policy.'
        }
    }
    if ($Mode -ceq 'Managed') {
        $policy = Invoke-Cs2BootstrapAws @('iam','get-policy','--policy-arn',$managedArn) -AllowMissing
        $attached = $false
        Set-Content -LiteralPath $file -Value $readJson -Encoding ascii
        $documentUri = "file://$($file.FullName)"
        if (!$policy) {
            $null = Invoke-Cs2BootstrapAws @('iam','create-policy','--policy-name',$managedName,'--policy-document',$documentUri)
        } else {
            $entities = Invoke-Cs2BootstrapAws @('iam','list-entities-for-policy','--policy-arn',$managedArn)
            if ($entities.PolicyUsers -or $entities.PolicyGroups -or
                @($entities.PolicyRoles | Where-Object RoleName -CNE $role).Count -or
                $policy.Policy.PermissionsBoundaryUsageCount) {
                throw 'The CS2 read policy is in use outside the deployment role or as a permissions boundary.'
            }
            $attached = @($entities.PolicyRoles | Where-Object RoleName -CEQ $role).Count -eq 1
            $version = Invoke-Cs2BootstrapAws @('iam','get-policy-version','--policy-arn',$managedArn,'--version-id',$policy.Policy.DefaultVersionId)
            if ((ConvertTo-Cs2PolicyJson $version.PolicyVersion.Document) -cne $readJson) {
                # IAM promotes the new version without detaching the role. Prior versions are retained.
                $updated = Invoke-Cs2BootstrapAws @('iam','create-policy-version','--policy-arn',$managedArn,
                    '--policy-document',$documentUri,'--set-as-default')
                if (!$updated.PolicyVersion.IsDefaultVersion) { throw 'IAM did not promote the new CS2 read policy version.' }
            }
        }
        if (!$attached) { $null = Invoke-Cs2BootstrapAws @('iam','attach-role-policy','--role-name',$role,'--policy-arn',$managedArn) }
        for ($attempt = 0; $attempt -lt 3; $attempt++) {
            if ($attempt) { Start-Sleep -Seconds 2 }
            $attachments = Invoke-Cs2BootstrapAws @('iam','list-attached-role-policies','--role-name',$role)
            if (@($attachments.AttachedPolicies | Where-Object PolicyArn -CEQ $managedArn).Count -eq 1) { break }
        }
        if ($attempt -eq 3) { throw 'Bootstrap did not attach the read policy to the deploy role.' }
    }
    Set-Content -LiteralPath $file -Value $inlineJson -Encoding ascii
    $null = Invoke-Cs2BootstrapAws @('iam','put-role-policy','--role-name',$role,'--policy-name',$InlinePolicyName,
        '--policy-document',"file://$($file.FullName)")
    Write-Host "Updated $role in $Mode mode."
} finally {
    Remove-Item -LiteralPath $file
}
