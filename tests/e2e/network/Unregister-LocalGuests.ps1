param(
    [Parameter(Mandatory)][string]$ResourceRoot,
    [Parameter(Mandatory)][string]$VBoxManage,
    [switch]$Execute
)

$ErrorActionPreference = 'Stop'
$ResourceRoot = (Resolve-Path -LiteralPath $ResourceRoot).Path
$manifest = Get-Content -LiteralPath (Join-Path $ResourceRoot 'manifest.json') -Raw | ConvertFrom-Json -AsHashtable
if ($manifest.project -ne 'innovatech-cs2-script2') { throw 'Unexpected resource owner' }
$env:VBOX_USER_HOME = Join-Path $ResourceRoot 'virtualbox'

$registered = & $VBoxManage list vms
if ($LASTEXITCODE -ne 0) { throw 'Could not inspect the project VirtualBox registry' }
$targets = foreach ($role in @('management', 'client-1', 'client-2')) {
    $vm = $manifest.vms[$role]
    if ($vm.name -ne "cs2-$role" -or $vm.uuid -notmatch '^[a-f0-9-]{36}$') { throw "Unexpected VM binding for $role" }
    if ($registered -notcontains ('"{0}" {{{1}}}' -f $vm.name, $vm.uuid)) {
        if ($registered -match [regex]::Escape($vm.uuid)) { throw 'The recorded UUID has a different VM name' }
        continue
    }
    $info = & $VBoxManage showvminfo $vm.uuid --machinereadable
    if ($LASTEXITCODE -ne 0) { throw "Could not read the recorded VM $role" }
    $directory = Join-Path $ResourceRoot "machines\$($vm.name)"
    $configuration = Join-Path $directory "$($vm.name).vbox"
    $cfg = ($info | Where-Object { $_ -like 'CfgFile=*' }).Replace('\\', '\')
    if ($cfg -ne ('CfgFile="{0}"' -f $configuration)) { throw "VM $role is outside the resource directory" }
    if ($info -notcontains 'VMState="poweroff"') { throw "Shut down the recorded VM $role gracefully first" }
    [pscustomobject]@{Role = $role; Id = $vm.uuid; Directory = $directory}
}

$targets | Format-Table
if ($Execute) {
    foreach ($target in $targets) {
        & $VBoxManage unregistervm $target.Id
        if ($LASTEXITCODE -ne 0) { throw "Unregister failed for $($target.Role)" }
    }
}
