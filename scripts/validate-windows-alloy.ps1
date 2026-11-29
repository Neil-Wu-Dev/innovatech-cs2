param([string]$CachePath = (Join-Path $PSScriptRoot '../work/alloy-validation'))
$ErrorActionPreference = 'Stop'
$null = New-Item -ItemType Directory -Force -Path $CachePath
$zip = Join-Path $CachePath 'alloy-windows-amd64.exe.zip'
$sha = '1e3a944360f942342231ab5ab0aa513d1e8517ff409dfd74f079ef6787dd71b0'
if (-not (Test-Path -LiteralPath $zip)) {
    Invoke-WebRequest -Uri 'https://github.com/grafana/alloy/releases/download/v1.11.3/alloy-windows-amd64.exe.zip' -OutFile $zip
}
if ((Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash -ne $sha) {
    throw "Windows Alloy SHA256 mismatch at $zip"
}
Expand-Archive -LiteralPath $zip -DestinationPath $CachePath -Force
$binary = Join-Path $CachePath 'alloy-windows-amd64.exe'
& $binary validate (Join-Path $PSScriptRoot '../monitoring/alloy/windows/config.alloy')
exit $LASTEXITCODE
