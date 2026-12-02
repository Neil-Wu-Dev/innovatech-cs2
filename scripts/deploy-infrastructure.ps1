#Requires -Version 5.1
[CmdletBinding()]
param([switch]$Preflight, [switch]$PlanOnly, [string]$ApprovedPlanSha256)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

function Invoke-Native([string]$Name, [string[]]$Arguments) {
    $argumentMode = Get-Variable PSNativeCommandArgumentPassing -ValueOnly -ErrorAction SilentlyContinue
    if ($Arguments -contains '' -and (!$argumentMode -or $argumentMode -eq 'Legacy') -and
        (Get-Command $Name).CommandType -eq 'Application') {
        $Arguments = @($Arguments | ForEach-Object { if ($_ -ceq '') { '""' } else { $_ } })
    }
    $previousEncoding = $null
    try {
        if ($PSVersionTable.PSEdition -eq 'Desktop') {
            $previousEncoding = [Console]::OutputEncoding
            [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
        }
        $input | & $Name @Arguments
        if ($LASTEXITCODE -ne 0) { throw "$Name failed (exit code $LASTEXITCODE)." }
    } finally {
        if ($previousEncoding) { [Console]::OutputEncoding = $previousEncoding }
    }
}
function ConvertTo-Cs2OrderedJsonValue($Value) {
    if ($Value -is [Collections.IDictionary]) {
        $map = [Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
        foreach ($name in $Value.Keys) {
            $map.Add($name, (ConvertTo-Cs2OrderedJsonValue $Value[$name]))
        }
        return ,$map
    }
    if ($Value -is [array]) {
        $items = [object[]]::new($Value.Length)
        for ($i = 0; $i -lt $items.Length; $i++) {
            $items[$i] = ConvertTo-Cs2OrderedJsonValue $Value[$i]
        }
        return ,$items
    }
    return ,$Value
}
function ConvertFrom-Cs2Json {
    param([Parameter(ValueFromPipeline, Mandatory)][string]$InputObject, [switch]$AsHashtable)
    begin { $lines = [Collections.Generic.List[string]]::new() }
    process { $lines.Add($InputObject) }
    end {
        $json = $lines -join [Environment]::NewLine
        if ($PSVersionTable.PSVersion.Major -ge 7) {
            return ,(ConvertFrom-Json -InputObject $json -AsHashtable:$AsHashtable -NoEnumerate)
        }
        if (!$AsHashtable) { return ,(ConvertFrom-Json -InputObject $json) }
        Add-Type -AssemblyName System.Web.Extensions
        $serializer = [Web.Script.Serialization.JavaScriptSerializer]::new()
        $serializer.MaxJsonLength = [int]::MaxValue
        $serializer.RecursionLimit = 1024
        return ,(ConvertTo-Cs2OrderedJsonValue ($serializer.DeserializeObject($json)))
    }
}
function Get-Cs2CompatibleHelper([string]$Path) {
    if ($PSVersionTable.PSVersion -ge [version]'7.3') { return $Path }
    # Keep both checked-in helpers as the source of the deployment gates.
    $source = [IO.File]::ReadAllText($Path)
    $source = $source -replace '(?im)^[ \t]*#requires[ \t]+-version[ \t]+7\.3[ \t]*\r?\n', ''
    $source = $source -replace '\bConvertFrom-Json(?=[^\r\n|;]*[ \t]-AsHashtable\b)', 'ConvertFrom-Cs2Json'
    if ($PSVersionTable.PSVersion.Major -eq 5) {
        $source = $source -replace '\.ContainsKey\(', '.Contains('
        $source = $source -replace '\bGet-Content(?=[ \t]+-Raw\b)', 'Get-Content -Encoding UTF8'
    }
    return [scriptblock]::Create($source)
}
function Get-Cs2Sha256([byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ,($sha.ComputeHash($Bytes)) }
    finally { $sha.Dispose() }
}
function Invoke-Cs2RestMethod([uri]$Uri, [int]$TimeoutSec) {
    $previous = [Net.ServicePointManager]::SecurityProtocol
    try {
        if ($PSVersionTable.PSEdition -eq 'Desktop' -and [int]$previous -ne 0) {
            [Net.ServicePointManager]::SecurityProtocol = $previous -bor [Net.SecurityProtocolType]::Tls12
        }
        Invoke-RestMethod -Uri $Uri -UseBasicParsing -TimeoutSec $TimeoutSec
    } finally {
        if ($PSVersionTable.PSEdition -eq 'Desktop') {
            [Net.ServicePointManager]::SecurityProtocol = $previous
        }
    }
}
function Get-Cs2PlanHash([string]$Json) {
    # Keep the digest independent of edition-specific JSON serialization.
    $members = [Collections.Generic.List[string]]::new()
    $member = [Text.StringBuilder]::new()
    $depth = 0
    foreach ($match in [regex]::Matches($Json, '"(?:[^"\\]|\\.)*"|[{}\[\],:]|[^\s"{}\[\],:]+')) {
        $token = $match.Value
        if ($depth -eq 1 -and $token -in ',', '}') {
            $entry = $member.ToString()
            if ($entry -and !$entry.StartsWith('"timestamp":', [StringComparison]::Ordinal)) {
                $members.Add($entry)
            }
            $null = $member.Clear()
        } elseif ($depth -gt 0) {
            $null = $member.Append($token)
        }
        if ($token -in '{', '[') { $depth++ }
        if ($token -in '}', ']') { $depth-- }
    }
    $bytes = [Text.Encoding]::UTF8.GetBytes('{' + ($members -join ',') + '}')
    return ([BitConverter]::ToString((Get-Cs2Sha256 $bytes)) -replace '-', '').ToLowerInvariant()
}
function Require-Env([string]$Name, [string]$Pattern) {
    $value = [Environment]::GetEnvironmentVariable($Name)
    if (!$value -or $value -cnotmatch $Pattern) { throw "Missing or invalid $Name." }
    return $value
}
function Get-UnchangedLambdaPackages($Snapshot, [string]$Repo, [string]$Region, [string]$Account) {
    $result = @{}
    $entries = @($Snapshot.resources | Where-Object {
        $_.module -ceq 'module.a1' -and $_.type -ceq 'aws_lambda_function' -and $_.name -ceq 'a1'
    })
    if (!$entries.Count) { return $result }
    if ($entries.Count -ne 1) { throw 'Unexpected Lambda resource set in the bound State.' }
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        Add-Type -AssemblyName System.Net.Http, System.IO.Compression
    }
    $httpOptions = [Net.Http.HttpClientHandler]::new()
    $httpOptions.AllowAutoRedirect = $false
    $http = [Net.Http.HttpClient]::new($httpOptions)
    $http.Timeout = [TimeSpan]::FromSeconds(20)
    $http.MaxResponseContentBufferSize = 1MB
    $utf8 = [Text.UTF8Encoding]::new($false, $true)
    try {
        foreach ($role in 'block-ip', 'event-processor', 'unblock-ip') {
            $stored = @($entries[0].instances | Where-Object { $_.index_key -ceq $role -and !$_['deposed'] })
            if (!$stored.Count) { continue }
            if ($stored.Count -ne 1) { throw "Ambiguous Lambda State for $role." }
            $old = $stored[0].attributes
            $name = "innovatech-cs2-$role"
            if ($old.function_name -cne $name -or $old.filename -isnot [string] -or
                $old.source_code_hash -cnotmatch '^[A-Za-z0-9+/]{43}=$') {
                throw "Unexpected Lambda package inputs in State for $role."
            }
            $live = Invoke-Native 'aws' @('lambda','get-function','--region',$Region,'--function-name',$name,'--output','json') |
                ConvertFrom-Cs2Json -AsHashtable
            if ($live.Configuration.FunctionArn -cne "arn:aws:lambda:${Region}:${Account}:function:${name}" -or
                $live.Configuration.PackageType -cne 'Zip' -or $live.Configuration.Handler -cne 'handler.handler') {
                throw "Unexpected live Lambda identity or handler for $role."
            }
            $url = [uri]$live.Code.Location
            if (!$url.IsAbsoluteUri -or $url.Scheme -cne 'https' -or
                $url.Host -notmatch '^(?:[a-z0-9-]+\.)*s3[.-][a-z0-9.-]*amazonaws\.com$') {
                throw "Unexpected Lambda package endpoint for $role."
            }
            $previous = [Net.ServicePointManager]::SecurityProtocol
            try {
                if ($PSVersionTable.PSEdition -eq 'Desktop' -and [int]$previous -ne 0) {
                    [Net.ServicePointManager]::SecurityProtocol = $previous -bor [Net.SecurityProtocolType]::Tls12
                }
                $bytes = $http.GetByteArrayAsync($url).GetAwaiter().GetResult()
            } catch {
                throw "Could not read the deployed Lambda package for $role."
            } finally {
                if ($PSVersionTable.PSEdition -eq 'Desktop') {
                    [Net.ServicePointManager]::SecurityProtocol = $previous
                }
            }
            $digest = [Convert]::ToBase64String((Get-Cs2Sha256 $bytes))
            if ($digest -cne $live.Configuration.CodeSha256) { throw "Live Lambda package checksum mismatch for $role." }
            $memory = [IO.MemoryStream]::new($bytes)
            $zip = [IO.Compression.ZipArchive]::new($memory)
            try {
                if ($zip.Entries.Count -ne 1 -or $zip.Entries[0].FullName -cne 'handler.py' -or
                    $zip.Entries[0].Length -gt 1MB) { continue }
                $reader = [IO.StreamReader]::new($zip.Entries[0].Open(), $utf8, $false)
                try { $deployed = $reader.ReadToEnd().Replace("`r`n", "`n") }
                finally { $reader.Dispose() }
                $desired = [IO.File]::ReadAllText((Join-Path $Repo "lambda/$role/handler.py"), $utf8).Replace("`r`n", "`n")
                if ($deployed -ceq $desired) {
                    $result[$role] = @{filename=$old.filename; source_code_hash=$old.source_code_hash; code_sha256=$digest}
                    Write-Host "Verified unchanged Lambda handler: $role"
                }
            } finally { $zip.Dispose(); $memory.Dispose() }
        }
    } finally { $http.Dispose() }
    return $result
}
$windows = [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
$architecture = if ($PSVersionTable.PSEdition -eq 'Desktop') {
    if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
} else {
    [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
}
if (!$windows -or $architecture -notin 'AMD64', 'X64') {
    throw 'The infrastructure deployment requires Windows x64.'
}
$localPreview = $PlanOnly -and $env:RUNNER_NAME -cne 'innovatech-cs2-runner'
if (!$localPreview -and $env:RUNNER_NAME -cne 'innovatech-cs2-runner') {
    throw 'This is not the authorized CS2 Windows runner.'
}
foreach ($tool in @('terraform','aws','git','ssh-keygen')) {
    Get-Command $tool -ErrorAction Stop | Out-Null
}
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$account = if ($localPreview) { '228755392058' } else { Require-Env 'CS2_AWS_ACCOUNT' '^228755392058$' }
$region = if ($localPreview) { 'eu-west-1' } else { Require-Env 'CS2_AWS_REGION' '^eu-west-1$' }
if (!$localPreview) {
    $null = Require-Env 'CS2_ROLE_ARN' '^arn:aws:iam::228755392058:role/innovatech-cs2-github-deploy$'
}
if ($Preflight) {
    Write-Host 'CS2 Windows runner infrastructure preflight passed.'
    return
}
$recover = !$PlanOnly -and $env:CS2_RECOVER_TAINTED_STATE -ceq 'true'
if (!$PlanOnly -and !$recover -and $ApprovedPlanSha256 -cnotmatch '^[a-f0-9]{64}$') {
    throw 'Apply requires the SHA-256 printed by a reviewed full plan.'
}
if (!$env:AWS_ACCESS_KEY_ID -or !$env:AWS_SECRET_ACCESS_KEY -or !$env:AWS_SESSION_TOKEN) {
    throw 'OIDC temporary AWS credentials are missing.'
}
$identity = Invoke-Native 'aws' @('sts','get-caller-identity','--region',$region,'--output','json') |
    ConvertFrom-Json
if ($identity.Account -cne $account -or
    (!$localPreview -and $identity.Arn -cnotmatch '^arn:aws:sts::228755392058:assumed-role/innovatech-cs2-github-deploy/cs2-[0-9]+-[0-9]+$')) {
    throw 'Unexpected AWS account or deployment role. Refusing to deploy.'
}
if (!$localPreview) {
    $expectedSha = Require-Env 'GITHUB_SHA' '^[0-9a-f]{40}$'
    if ((Invoke-Native 'git' @('-C',$repo,'rev-parse','HEAD')).Trim() -cne $expectedSha) {
        throw 'Checked-out commit does not match the GitHub deployment commit.'
    }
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
if ($localPreview -and !(Test-Path -LiteralPath $state -PathType Leaf)) {
    throw 'Local preview requires the existing bound State.'
}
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
    if ((Test-Path -LiteralPath $state) -or (Test-Path -LiteralPath $key) -or (Test-Path -LiteralPath $publicKeyFile)) {
        throw 'Incomplete existing CS2 SSH key pair; refusing to replace it.'
    }
    Invoke-Native 'ssh-keygen' @('-q','-t','ed25519','-f',$key,'-N','') | Out-Null
}
$publicKey = (Get-Content -Raw -LiteralPath $publicKeyFile).Trim()
if ($publicKey -cnotmatch '^ssh-ed25519 [A-Za-z0-9+/]+={0,2}( .*)?$') {
    throw 'CS2 SSH public key is invalid.'
}
$keyMaterial = ($publicKey -split '\s+')[0..1] -join ' '
if (!$PlanOnly) {
    $derivedKey = (Invoke-Native 'ssh-keygen' @('-y','-P','','-f',$key)).Trim()
    if ((($derivedKey -split '\s+')[0..1] -join ' ') -cne $keyMaterial) {
        throw 'The existing EC2 private key does not match its public key.'
    }
}
if (!(Test-Path -LiteralPath $vars) -and (Test-Path -LiteralPath $state)) {
    throw 'Existing state requires its persistent Sandbox variables file.'
}
if (!(Test-Path -LiteralPath $vars)) {
    $publicIp = ([string](Invoke-Cs2RestMethod -Uri 'https://checkip.amazonaws.com' -TimeoutSec 20)).Trim()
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
    $guard = Get-Cs2CompatibleHelper (Join-Path $PSScriptRoot 'check-plan.ps1')
    $packages = @{}
    if (Test-Path -LiteralPath $state) {
        & $guard -StatePath $state
        $snapshot = Get-Content -Raw -Encoding UTF8 -LiteralPath $state | ConvertFrom-Cs2Json -AsHashtable
        $packages = Get-UnchangedLambdaPackages $snapshot $repo $region $account
        $stateKey = @($snapshot.resources | Where-Object {
            $_.module -ceq 'module.network' -and $_.type -ceq 'aws_key_pair' -and $_.name -ceq 'this'
        })
        if ($stateKey.Count) {
            $storedKey = $stateKey[0].instances[0].attributes.public_key
            $awsKeys = (Invoke-Native 'aws' @('ec2','describe-key-pairs','--region',$region,
                '--key-names','innovatech-cs2-ssh','--include-public-key','--output','json') |
                ConvertFrom-Cs2Json -AsHashtable)['KeyPairs']
            if ($stateKey.Count -ne 1 -or !$storedKey -or
                (($storedKey.Trim() -split '\s+')[0..1] -join ' ') -cne $keyMaterial -or
                $awsKeys.Count -ne 1 -or $awsKeys[0].KeyPairId -cne $stateKey[0].instances[0].attributes.key_pair_id -or
                (($awsKeys[0].get_Item('PublicKey') -split '\s+')[0..1] -join ' ') -cne $keyMaterial) {
                throw 'The EC2 key registered in existing Terraform State does not match the deployment key.'
            }
            # The provider treats a comment-only change as key-pair replacement.
            $publicKey = $storedKey
        }
    }
    $tf = @("-chdir=$tfDir")
    $initArgs = $tf + @('init','-input=false','-reconfigure','-lockfile=readonly')
    $plugins = if ($env:CS2_TF_PLUGIN_DIR) { $env:CS2_TF_PLUGIN_DIR } else { Join-Path $tfDir '.terraform/providers' }
    if (!(Test-Path -LiteralPath $plugins -PathType Container)) {
        throw 'Set CS2_TF_PLUGIN_DIR to the existing Terraform provider cache.'
    }
    $plugins = (Resolve-Path -LiteralPath $plugins).Path
    $initArgs += "-plugin-dir=$plugins"
    $backendArg = "-backend-config=path=$($state.Replace('\','/'))"
    Invoke-Native 'terraform' ($initArgs + $backendArg) | Out-Host
    Invoke-Native 'terraform' ($tf + @('validate','-no-color')) | Out-Host
    $planArgs = $tf + @('plan','-input=false','-no-color','-lock-timeout=2m',
        "-var-file=$vars","-var=aws_account_id=$account","-var=aws_region=$region",
        "-var=ssh_public_key=$publicKey")
    $packageVars = Join-Path $runDir 'lambda-packages.tfvars.json'
    $packageJson = @{unchanged_lambda_packages=$packages} | ConvertTo-Json -Depth 5
    [IO.File]::WriteAllText($packageVars, $packageJson + [Environment]::NewLine, [Text.UTF8Encoding]::new($false))
    $planArgs += "-var-file=$packageVars"
    if ($recover) {
        if ($PlanOnly) { throw 'State recovery requires its own explicitly authorized deployment run.' }
        $recoveryHelper = Get-Cs2CompatibleHelper (Join-Path $PSScriptRoot 'recover-infrastructure-state.ps1')
        . $recoveryHelper
        $recovery = Repair-Cs2State $state $runDir $region $tf $initArgs $planArgs $backendArg
        if ($recovery.Blocked) { throw "State recovery blocked: $($recovery.Blocked -join '; ')" }
        & $guard -StatePath $state
        Write-Host 'State recovery checked. Run and review a new full plan before applying.'
        return
    }
    $plan = Join-Path $runDir 'checked.tfplan'
    Invoke-Native 'terraform' ($planArgs + "-out=$plan") | Out-Host
    $planJson = Invoke-Native 'terraform' ($tf + @('show','-json',$plan))
    $planJson = $planJson -join "`n"
    & $guard -Account $account -Region $region -PlanJson $planJson -AllowReviewedLifecycle
    $planHash = Get-Cs2PlanHash $planJson
    Write-Host "Reviewed plan SHA-256: $planHash"
    if ($PlanOnly) { return }
    $legacyHash = $null
    if ($ApprovedPlanSha256 -cne $planHash -and $PSVersionTable.PSVersion -ge [version]'7.3') {
        $review = $planJson | ConvertFrom-Cs2Json -AsHashtable
        $review.Remove('timestamp') | Out-Null
        $reviewBytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $review -Depth 100 -Compress))
        $legacyHash = ([BitConverter]::ToString((Get-Cs2Sha256 $reviewBytes)) -replace '-', '').ToLowerInvariant()
    }
    if ($ApprovedPlanSha256 -cne $planHash -and $ApprovedPlanSha256 -cne $legacyHash) {
        throw 'The full plan has changed since review. Refresh and review the plan before applying.'
    }
    if (Test-Path -LiteralPath $state) {
        $backup = "$state.pre-apply-$([DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ'))-$([guid]::NewGuid().ToString('N')).bak"
        Copy-Item -LiteralPath $state -Destination $backup
        if ((Get-FileHash -LiteralPath $backup).Hash -cne (Get-FileHash -LiteralPath $state).Hash) {
            throw 'The pre-apply state backup could not be verified.'
        }
        Write-Host "Verified pre-apply state backup: $backup"
    }
    if (!(Test-Path -LiteralPath $binding)) {
        @{ account=$account; region=$region } | ConvertTo-Json |
            Set-Content -LiteralPath $binding -Encoding ascii
    }
    Invoke-Native 'terraform' ($tf + @('apply','-input=false','-no-color','-lock-timeout=2m',$plan)) | Out-Host
    $outputs = Invoke-Native 'terraform' ($tf + @('output','-json')) | ConvertFrom-Cs2Json -AsHashtable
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
    $health = Invoke-Cs2RestMethod -Uri ($api.AbsoluteUri.TrimEnd('/') + '/') -TimeoutSec 30
    if ($health.service -cne 'innovatech-cs2' -or $health.status -cne 'ok') {
        throw 'CS2 test API did not return the expected health response.'
    }
    Write-Host 'CS2 AWS infrastructure Apply and Mock API verification PASSED.'
    Write-Host 'On-premises Ansible/monitoring/Shuffle rollout is not part of this infrastructure-only workflow.'
} finally {
    if ($lock) { $lock.Dispose() }
    if ($runDir -and (Test-Path -LiteralPath $runDir)) {
        Remove-Item -LiteralPath $runDir -Recurse -Force
    }
}
