#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'powershell-compat.ps1')
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path

if ($PSVersionTable.PSEdition -eq 'Desktop') {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
}
function Assert-English([string]$Content, [string]$Name) {
    $han = [regex]::Match($Content, '[\u3005\u3007\u303B\u3400-\u4DBF\u4E00-\u9FFF\uF900-\uFAFF]|[\uD840-\uD888][\uDC00-\uDFFF]')
    if ($han.Success) { throw "Han character in $Name at offset $($han.Index)." }
}
function Read-Json([string]$Path) {
    Get-Content -Encoding UTF8 -LiteralPath (Join-Path $repo $Path) -Raw | ConvertFrom-Cs2Json -AsHashtable
}
function Assert-Workflow([string]$Content, [string]$Pattern) {
    if ($Content -cnotmatch $Pattern) { throw "Workflow contract is missing: $Pattern" }
}

$files = & git -C $repo ls-files -z --cached --others --exclude-standard
if ($LASTEXITCODE -ne 0) { throw 'Could not list project files.' }
foreach ($relative in (($files -join "`n") -split "`0" | Sort-Object -Unique)) {
    if (!$relative) { continue }
    $file = Join-Path $repo $relative
    if (!(Test-Path -LiteralPath $file -PathType Leaf)) { continue }
    Assert-English $relative $relative
    if ($relative.EndsWith('.zip', 'OrdinalIgnoreCase')) {
        $archive = [IO.Compression.ZipFile]::OpenRead($file)
        try {
            foreach ($entry in $archive.Entries) {
                Assert-English $entry.FullName $relative
                if ($entry.Name.EndsWith('.py', 'OrdinalIgnoreCase')) {
                    $reader = [IO.StreamReader]::new($entry.Open())
                    try { Assert-English ($reader.ReadToEnd()) "$relative/$($entry.FullName)" }
                    finally { $reader.Dispose() }
                }
            }
        } finally { $archive.Dispose() }
    } else {
        Assert-English ([IO.File]::ReadAllText($file)) $relative
        if ($relative.EndsWith('.json', 'OrdinalIgnoreCase')) { $null = Read-Json $relative }
    }
}
Write-Host 'No Han characters found in project files.'

foreach ($stack in 'monitoring/docker', 'shuffle/deployment') {
    Push-Location (Join-Path $repo $stack)
    try {
        & docker compose --env-file .env.example -f compose.yml config --quiet
        if ($LASTEXITCODE -ne 0) { throw "Invalid Compose configuration: $stack" }
    } finally { Pop-Location }
}
$rules = (Read-Json 'monitoring/grafana/provisioning/alerting/rules.json').groups[0].rules
if (!$rules) { throw 'Grafana alert rules are missing.' }
foreach ($rule in $rules) {
    if (!$rule.data[0].model.expr.StartsWith('sum by (host)', 'Ordinal') -or
        $rule.data[1].model.expression -cne '$A >= 5' -or $rule.labels.route -cne 'shuffle') {
        throw "Unexpected Grafana alert rule: $($rule.title)"
    }
}
$pattern = Read-Json 'terraform/modules/a1/sqli-pattern.json'
if ($pattern.Count -ne 3 -or $pattern.source.Count -ne 1 -or $pattern.source[0] -cne 'innovatech.cs2.waf' -or
    $pattern['detail-type'].Count -ne 1 -or $pattern['detail-type'][0] -cne 'SQLInjectionDetected' -or
    $pattern.detail.Count -ne 1 -or $pattern.detail.ip_version.Count -ne 1 -or $pattern.detail.ip_version[0] -ne 4) {
    throw 'Unexpected SQL injection event pattern.'
}

$build = Get-Content -Encoding UTF8 -LiteralPath (Join-Path $repo '.github/workflows/build.yml') -Raw
$deploy = Get-Content -Encoding UTF8 -LiteralPath (Join-Path $repo '.github/workflows/deploy.yml') -Raw
if (($build + $deploy) -match 'actions/setup-python@') { throw 'Automatic Python installation is forbidden.' }
Assert-Workflow $build '(?m)^  push:\s*\n    branches: \[develop, main\]\s*$'
Assert-Workflow $deploy '(?m)^on:\s*\n  workflow_dispatch:\s*\n(?:^ {4,}[^\r\n]*\r?\n)*^permissions:'
Assert-Workflow $deploy '(?m)^      initialize_state:\s*\n        description: [^\r\n]+\r?\n        type: boolean\s*\n        default: false\s*$'
Assert-Workflow $deploy "(?m)^    if: github.repository == 'Neil-Wu-Dev/innovatech-cs2' && github.ref == 'refs/heads/main'\s*$"
Assert-Workflow $deploy '(?m)^    runs-on: \[self-hosted, Windows, X64, cs2-lab\]\s*$'
Assert-Workflow $deploy '(?m)^    environment: cs2-sandbox\s*$'
Assert-Workflow $deploy '(?m)^      id-token: write\s*$'
Assert-Workflow $deploy '(?m)^      CS2_AWS_ACCOUNT: \$\{\{ vars\.AWS_ACCOUNT_ID \}\}\s*$'
Assert-Workflow $deploy '(?m)^      CS2_INIT_STATE: \$\{\{ inputs\.initialize_state \}\}\s*$'
Assert-Workflow $deploy '(?m)^        run: \./scripts/deploy-infrastructure\.ps1 -Preflight\s*$'
Assert-Workflow $deploy '(?m)^            \./scripts/deploy-infrastructure\.ps1 -PlanOnly\s*$'
Assert-Workflow $deploy '(?m)^            \./scripts/deploy-infrastructure\.ps1 -ApprovedPlanSha256 \$env:CS2_APPROVED_PLAN_SHA256\s*$'
$oidc = [regex]::Matches($deploy, '(?m)^        uses: aws-actions/configure-aws-credentials@[^\r\n]+\r?\n        with:\r?\n(?:^ {10}[^\r\n]+\r?\n)+')
if ($oidc.Count -ne 1) { throw 'Expected one AWS OIDC authentication step.' }
Assert-Workflow $oidc[0].Value '(?m)^          role-to-assume: \$\{\{ vars\.AWS_ROLE_ARN \}\}\s*$'
Assert-Workflow $oidc[0].Value '(?m)^          aws-region: \$\{\{ vars\.AWS_REGION \}\}\s*$'
Assert-Workflow $oidc[0].Value '(?m)^          allowed-account-ids: \$\{\{ vars\.AWS_ACCOUNT_ID \}\}\s*$'
if ($oidc[0].Value -match '(?m)^\s*(aws-access-key-id|aws-secret-access-key|aws-session-token|aws-profile|force-skip-oidc):') {
    throw 'The AWS login must use OIDC.'
}
Write-Host 'JSON, Compose, monitoring rules, and workflow contracts passed.'
