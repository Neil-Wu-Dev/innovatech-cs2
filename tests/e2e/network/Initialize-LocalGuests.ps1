param(
    [Parameter(Mandatory)][string]$ResourceRoot,
    [Parameter(Mandatory)][string]$VBoxManage,
    [switch]$RepairManagementBoot
)

$ErrorActionPreference = 'Stop'
$ResourceRoot = (Resolve-Path -LiteralPath $ResourceRoot).Path
$manifest = Get-Content -LiteralPath (Join-Path $ResourceRoot 'manifest.json') -Raw | ConvertFrom-Json -AsHashtable
if ($manifest.project -ne 'innovatech-cs2-script2') { throw 'Unexpected resource owner' }
if (-not (Test-Path -LiteralPath $VBoxManage -PathType Leaf)) { throw 'Select the installed VBoxManage executable' }
$env:VBOX_USER_HOME = Join-Path $ResourceRoot 'virtualbox'
$env:TEMP = $ResourceRoot
$env:TMP = $ResourceRoot

function Invoke-VBox {
    & $VBoxManage @args
    if ($LASTEXITCODE -ne 0) { throw "VBoxManage $($args[0]) failed ($LASTEXITCODE)" }
}

if ($RepairManagementBoot) {
    $vm = $manifest.vms.management
    if ($vm.name -cne 'cs2-management' -or $vm.uuid -notmatch '^[a-f0-9-]{36}$') { throw 'Unexpected Management binding' }
    $info = Invoke-VBox showvminfo $vm.uuid --machinereadable
    $expected = Join-Path $ResourceRoot 'machines\cs2-management\cs2-management.vbox'
    $cfg = ($info | Where-Object { $_ -like 'CfgFile=*' }).Replace('\\', '\')
    if ($cfg -ne ('CfgFile="{0}"' -f $expected)) { throw 'Unexpected Management configuration path' }
    if ($info -notcontains 'VMState="poweroff"') { throw 'Shut down Management safely before repairing the clock interface.' }
    if ($info -notcontains 'paravirtprovider="minimal"') {
        Invoke-VBox modifyvm $vm.uuid --paravirt-provider=minimal
    }
    return
}

# Windows IMAPI supplies the ISO and Joliet filesystems for the NoCloud seed.
if (-not ('Cs2SeedStream' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;

public static class Cs2SeedStream {
    public static void Write(object source, string path) {
        var stream = (IStream)source;
        var buffer = new byte[65536];
        var count = Marshal.AllocHGlobal(sizeof(int));
        try {
            using (var file = new FileStream(path, FileMode.CreateNew)) {
                while (true) {
                    stream.Read(buffer, buffer.Length, count);
                    int read = Marshal.ReadInt32(count);
                    if (read == 0) break;
                    file.Write(buffer, 0, read);
                }
            }
        } finally { Marshal.FreeHGlobal(count); }
    }
}
'@
}

$keyDir = Join-Path $ResourceRoot 'ssh'
$null = New-Item -ItemType Directory -Force -Path $keyDir
$key = Join-Path $keyDir 'host-bootstrap'
if (-not (Test-Path -LiteralPath $key)) {
    & ssh-keygen.exe -q -t ed25519 -N '' -C 'cs2-local-bootstrap' -f $key
    if ($LASTEXITCODE -ne 0) { throw 'The local bootstrap SSH key could not be created' }
}
$authorizedKey = (Get-Content -LiteralPath "$key.pub" -Raw).Trim()
if ($authorizedKey -notmatch '^ssh-ed25519 [0-9A-Za-z+/=]+(?: .*)?$') { throw 'Invalid bootstrap public key' }

foreach ($role in @('management', 'client-1', 'client-2')) {
    $vm = $manifest.vms[$role]
    if ($vm.name -ne "cs2-$role" -or $vm.uuid -notmatch '^[a-f0-9-]{36}$') { throw "Unexpected VM binding for $role" }
    $directory = Join-Path $ResourceRoot "machines\$($vm.name)"
    $info = Invoke-VBox showvminfo $vm.uuid --machinereadable
    $cfg = ($info | Where-Object { $_ -like 'CfgFile=*' }).Replace('\\', '\')
    if ($cfg -ne "CfgFile=`"$directory\$($vm.name).vbox`"") { throw "VM $role is outside the resource directory" }
    if ($info -contains 'VMState="running"') { continue }
    if ($info -notcontains 'VMState="poweroff"') { throw "VM $role is in an unsupported state" }
    if ($role -eq 'management' -and $info -notcontains 'paravirtprovider="minimal"') {
        Invoke-VBox modifyvm $vm.uuid --paravirt-provider=minimal
    }

    $iso = Join-Path $directory 'seed.iso'
    if (-not (Test-Path -LiteralPath $iso)) {
        $seed = Join-Path $directory 'seed'
        $null = New-Item -ItemType Directory -Force -Path $seed
        $metadata = "instance-id: cs2-$($vm.uuid)`nlocal-hostname: $($vm.name)`n"
        Set-Content -LiteralPath (Join-Path $seed 'meta-data') -Value $metadata -Encoding utf8NoBOM -NoNewline
        $packages = @('openssh-server', 'python3', 'wireguard-tools', 'curl')
        if ($role -eq 'management') { $packages += 'ansible-core' }
        $data = [ordered]@{
            hostname = $vm.name
            manage_etc_hosts = $true
            ssh_pwauth = $false
            disable_root = $true
            ssh_genkeytypes = @('ed25519', 'rsa', 'ecdsa')
            users = @(@{name = 'cs2admin'; shell = '/bin/bash'; groups = @('sudo'); lock_passwd = $true;
                        sudo = 'ALL=(ALL) NOPASSWD:ALL'; ssh_authorized_keys = @($authorizedKey)})
            package_update = $true
            packages = $packages
            runcmd = @('printf "CS2_MACHINE_ID "; cat /etc/machine-id',
                       'printf "CS2_SSH_HOST_KEY "; cat /etc/ssh/ssh_host_ed25519_key.pub')
            output = @{all = '| tee -a /var/log/cloud-init-output.log /dev/ttyS0'}
        }
        $userData = "#cloud-config`n" + ($data | ConvertTo-Json -Depth 8)
        Set-Content -LiteralPath (Join-Path $seed 'user-data') -Value $userData -Encoding utf8NoBOM
        $image = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
        $image.FileSystemsToCreate = 3
        $image.VolumeName = 'CIDATA'
        $image.Root.AddTree($seed, $false)
        [Cs2SeedStream]::Write($image.CreateResultImage().ImageStream, $iso)
    }
    if ($info -notcontains 'storagecontrollername1="VirtioSCSI"' -and $info -notcontains 'storagecontrollername0="VirtioSCSI"') {
        throw "VM $role must use the VirtioSCSI controller for the minimal Ubuntu image"
    }
    if (($info | Where-Object { $_ -like '"VirtioSCSI-1-0"=*' }).Replace('\\', '\') -ne ('"VirtioSCSI-1-0"="' + $iso + '"')) {
        Invoke-VBox storageattach $vm.uuid --storagectl VirtioSCSI --port 1 --device 0 --type dvddrive --medium $iso
    }
    Invoke-VBox startvm $vm.uuid --type headless
}
