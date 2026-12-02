"""Install the repository WireGuard client config on the three pinned local guests."""
import argparse
import ipaddress
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
import os
import base64
import hashlib
import getpass
import secrets
import time


ROOT = Path(__file__).resolve().parents[3]
ROLES = ("management", "client-1", "client-2")
WG_KEY = re.compile(r"[A-Za-z0-9+/]{43}=")
INSTALLER = r"""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

os.umask(0o077)
directory = Path("/etc/wireguard")
key_path = directory / "cs2-script2.key"
key = key_path.read_text(encoding="ascii").strip()
if not re.fullmatch(r"[A-Za-z0-9+/]{43}=", key) or key_path.stat().st_mode & 0o077:
    raise SystemExit("Expected the protected, existing CS2 guest WireGuard private key.")
expected = sys.argv[1]
public = subprocess.run(["wg", "pubkey"], input=key + "\n", text=True, capture_output=True, check=True).stdout.strip()
if public != expected:
    raise SystemExit("Guest WireGuard private key does not match the recorded public peer.")
template = sys.stdin.read().replace("\r\n", "\n")
content = template.replace("CS2_LOCAL_PRIVATE_KEY", key)
with tempfile.TemporaryDirectory(dir=directory) as staging:
    candidate = Path(staging) / "wg0.conf"
    candidate.write_text(content, encoding="ascii")
    subprocess.run(["wg-quick", "strip", str(candidate)], stdout=subprocess.DEVNULL, check=True)
    target = directory / "wg0.conf"
    if target.is_symlink():
        raise SystemExit("Refusing to replace a symlinked WireGuard configuration.")
    active = subprocess.run(["systemctl", "is-active", "--quiet", "wg-quick@wg0"]).returncode == 0
    live = subprocess.run(["ip", "link", "show", "wg0"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    if live and not active:
        raise SystemExit("Refusing an unmanaged wg0 interface.")
    if active and (not target.exists() or target.read_text(encoding="ascii") != content):
        raise SystemExit("Stop the managed local VPN before changing its configuration.")
    if target.exists() and target.read_text(encoding="ascii") != content:
        previous = target.read_text(encoding="ascii")
        if (not previous.startswith(("# Managed by CS2 Script 2\n", "# CS2 Script 2 managed\n"))
                or f"PrivateKey = {key}\n" not in previous):
            raise SystemExit("An existing WireGuard config has a different owner or key.")
    if not target.exists() or target.read_text(encoding="ascii") != content:
        os.replace(candidate, target)
    os.chmod(target, 0o600)
subprocess.run(["systemctl", "disable", "wg-quick@wg0"], stdout=subprocess.DEVNULL, check=True)
"""


def render_peer(role, gateway_ip, gateway_key):
    if role not in ROLES or not ipaddress.IPv4Address(gateway_ip).is_global or not WG_KEY.fullmatch(gateway_key):
        raise ValueError("Invalid scoped peer configuration.")
    address = {"management": "10.73.0.4", "client-1": "10.73.0.2", "client-2": "10.73.0.3"}[role]
    return f"""# Managed by CS2 Script 2
[Interface]
Address = {address}/32
PrivateKey = CS2_LOCAL_PRIVATE_KEY
PostUp = resolvectl dns %i 10.73.0.1; resolvectl domain %i '~cs2.internal'; resolvectl default-route %i false
PreDown = resolvectl revert %i

[Peer]
PublicKey = {gateway_key}
Endpoint = {gateway_ip}:51820
AllowedIPs = 10.72.0.0/16, 10.73.0.0/24
PersistentKeepalive = 25
"""


def network_service(script, deploy):
    """Use a transient task with the real service account; remove task and log on exit."""
    if os.name != "nt":
        raise RuntimeError("Run local preparation on Windows.")
    ps = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    ident = __import__("uuid").uuid4().hex
    log = deploy / ("cs2-access-" + ident + ".tmp")
    task = "CS2-PrepareAccess-" + ident
    def q(value):
        return "'" + str(value).replace("'", "''") + "'"
    child = "$ErrorActionPreference='Stop'\n$log=" + q(log) + "\n" + r"""
function Write-Result($message) { Add-Content -LiteralPath $log -Value ([string]$message) -Encoding UTF8 }
try {
    if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-20') { throw 'Incorrect task account.' }
""" + script + r"""
    Write-Result 'PASS: NETWORK SERVICE operation.'
    exit 0
} catch { Write-Result $_.Exception.Message; exit 1 }
"""
    encoded = base64.b64encode(child.encode("utf-16-le")).decode("ascii")
    wrapper = "$ErrorActionPreference='Stop'\n$name=" + q(task) + "\n$log=" + q(log) + "\n$ps=" + q(ps) + "\n$encoded=" + q(encoded) + r"""
$registered=$false; $created=$false
try {
    $null=New-Item -ItemType File -Path $log -ErrorAction Stop
    $created=$true
    & icacls.exe $log /inheritance:r /grant:r '*S-1-5-32-544:(F)' '*S-1-5-18:(F)' '*S-1-5-20:(M)' | Out-Null
    if ($LASTEXITCODE) { throw 'Temporary log ACL setup failed.' }
    $action=New-ScheduledTaskAction -Execute $ps -Argument "-NoProfile -NonInteractive -EncodedCommand $encoded"
    $principal=New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\NETWORK SERVICE' -LogonType ServiceAccount
    $settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Seconds 90) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $name -Action $action -Principal $principal -Settings $settings | Out-Null
    $registered=$true
    $before=(Get-ScheduledTaskInfo -TaskName $name).LastRunTime
    Start-ScheduledTask -TaskName $name
    $deadline=(Get-Date).AddSeconds(100)
    do {
        Start-Sleep -Seconds 1
        $info=Get-ScheduledTaskInfo -TaskName $name
        $state=(Get-ScheduledTask -TaskName $name).State
        if ((Get-Date) -gt $deadline) { throw 'Network Service operation timed out.' }
    } until ($info.LastRunTime -gt $before -and $state -notin @('Running','Queued'))
    Get-Content -LiteralPath $log | Write-Output
    if ($info.LastTaskResult -ne 0) { throw "Network Service operation failed: $($info.LastTaskResult)" }
} finally {
    if ($registered) { Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue; Unregister-ScheduledTask -TaskName $name -Confirm:$false }
    if ($created) { Remove-Item -LiteralPath $log -Force }
}
"""
    subprocess.run([str(ps), "-NoProfile", "-NonInteractive", "-Command", wrapper], check=True, timeout=130)


def prepare_management(root, service_stage=None):
    # This operator-only mode uses the existing local bootstrap identity, not the EC2 private key.
    sys.path.insert(0, str(ROOT))
    from tests.e2e.common.vm import load_settings, inventory, selected, change, wait_power_state, wait_ready
    from tests.e2e.common.validation import Management, lock_guests
    from tests.e2e.common.vm import shutdown_bound_guest
    root = root.resolve()
    settings_path = root / "settings.json"
    settings = load_settings(settings_path)
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8-sig"))
    if manifest.get("project") != "innovatech-cs2-script2" or settings["vms"]["management"]["id"] != manifest["vms"]["management"]["uuid"]:
        raise RuntimeError("Management binding does not match the existing manifest.")
    cfg = settings["management"]
    if cfg["ssh_target"] != "cs2admin@127.0.0.1" or cfg["ssh_port"] != 52221:
        raise RuntimeError("Unexpected Management loopback SSH binding.")
    lock = lock_guests(settings, settings_path)
    started = False
    try:
        state = selected(settings, inventory(settings), "management")["state"].lower()
        if state == "poweroff":
            started = True
            change(settings, "management", "start", confirm=True)
        elif state != "running":
            raise RuntimeError("Management VM is not in a supported state.")
        # Recover an already running Management guest from an
        # interrupted access-preparation operation.
        if state == "running" and service_stage is None:
            started = True
        wait_ready(settings, "management", timeout=120)
        mgmt = Management(settings)
        if service_stage:
            configure_service_inputs(mgmt, service_stage)
            return
        deploy = Path(r"D:\CS2Deployment")
        if not deploy.is_dir() or deploy.is_symlink():
            raise RuntimeError("Existing deployment root is unavailable.")
        # These are the already documented runner-to-Management input paths.
        identity = deploy / "management-ssh.key"
        public = deploy / "management-ssh.key.pub"
        known = deploy / "management-known-hosts"
        for p in (identity, public, known):
            if p.is_symlink() or (p.exists() and not p.is_file()):
                raise RuntimeError("Unexpected deployment input type.")
        network_service(r"""
    $key='D:\CS2Deployment\management-ssh.key'
    $pub="$key.pub"
    $exe="$env:SystemRoot\System32\OpenSSH\ssh-keygen.exe"
    if ((Test-Path -LiteralPath $key) -ne (Test-Path -LiteralPath $pub)) { throw 'Existing Management key pair is incomplete; refusing replacement.' }
    if (!(Test-Path -LiteralPath $key)) {
        $pi=New-Object Diagnostics.ProcessStartInfo
        $pi.FileName=$exe; $pi.Arguments='-q -t ed25519 -N "" -f "D:\CS2Deployment\management-ssh.key"'
        $pi.UseShellExecute=$false; $pi.CreateNoWindow=$true
        $proc=[Diagnostics.Process]::Start($pi)
        if (!$proc.WaitForExit(20000)) { $proc.Kill(); throw 'Management key generation timed out.' }
        if ($proc.ExitCode -ne 0) { throw "Management key generation failed: $($proc.ExitCode)" }
    }
    # Read only the owner and DACL, never the privileged SACL.
    $sections = [Security.AccessControl.AccessControlSections]::Access -bor [Security.AccessControl.AccessControlSections]::Owner

    $acl = [IO.File]::GetAccessControl($key, $sections)

    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-20') {
        throw 'Unexpected dedicated Management key owner.'
    }

    # Apply only the DACL of the dedicated Management key.
    $protected = New-Object Security.AccessControl.FileSecurity
    $protected.SetAccessRuleProtection($true, $false)

    foreach ($sid in @('S-1-5-20','S-1-5-18','S-1-5-32-544')) {
        $obj = [Security.Principal.SecurityIdentifier]::new($sid)
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $obj, 'FullControl', 'Allow'
        )
        $protected.AddAccessRule($rule)
    }

    [IO.File]::SetAccessControl($key, $protected)

    $acl = [IO.File]::GetAccessControl($key, $sections)

    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-20' -or !$acl.AreAccessRulesProtected) {
        throw 'Management private key ACL verification failed.'
    }

    foreach ($rule in $acl.Access) {
        if ($rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-20','S-1-5-18','S-1-5-32-544') -or $rule.AccessControlType -ne 'Allow') { throw 'Existing Management private key ACL is not restricted.' }
    }
    $derived=@(& $exe -y -f $key 2>&1)
    if ($LASTEXITCODE -ne 0) { throw 'Cannot derive public key from existing Management private key.' }
    $actual=(([string]$derived[0]).Trim() -split '\s+')[0..1] -join ' '
    $stored=((Get-Content -LiteralPath $pub -Raw).Trim() -split '\s+')[0..1] -join ' '
    if ($actual -cne $stored -or $stored -cnotmatch '^ssh-ed25519 [A-Za-z0-9+/]+={0,2}$') { throw 'Management key-pair mismatch.' }
    Write-Result 'PASS: dedicated Management key pair and ACL.'
""", deploy)
        material = " ".join(public.read_text(encoding="ascii").split()[:2])
        if not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]+={0,2}", material):
            raise RuntimeError("Dedicated Management public key is malformed.")
        keygen = Path(os.environ["SystemRoot"]) / "System32/OpenSSH/ssh-keygen.exe"
        pins = subprocess.run([str(keygen), "-F", "[127.0.0.1]:52221", "-f", cfg["known_hosts_file"]],
                              capture_output=True, text=True, check=True).stdout
        lines = [line for line in pins.splitlines() if line and not line.startswith("#")]
        if not lines:
            raise RuntimeError("No previously trusted Management host key was found.")
        if known.exists():
            current_pins = subprocess.run([str(keygen), "-F", "[127.0.0.1]:52221", "-f", str(known)],
                                          capture_output=True, text=True, check=True).stdout
            current = {tuple(line.split()[1:3]) for line in current_pins.splitlines() if line and not line.startswith("#")}
            trusted = {tuple(line.split()[1:3]) for line in lines}
            if not current or not current <= trusted:
                raise RuntimeError("Existing runner host pins differ from the trusted local Management identity.")
        else:
            with known.open("x", encoding="ascii", newline="\n") as f:
                f.write("\n".join(lines) + "\n")
            # Pin integrity matters: public file, restricted write access.
            subprocess.run(["icacls.exe", str(known), "/inheritance:r", "/grant:r",
                            "*S-1-5-32-544:(F)", "*S-1-5-18:(F)", "*S-1-5-20:(R)"], check=True)
        enrollment = r"""
import os, sys
from pathlib import Path
key = sys.argv[1]
p = Path.home()/'.ssh'/'authorized_keys'
if p.is_symlink() or not p.is_file() or p.stat().st_uid != os.getuid() or p.stat().st_mode & 0o077:
    raise SystemExit('Unexpected local authorized_keys ownership or permissions')
line = 'restrict,port-forwarding,permitopen="10.72.10.10:22",permitopen="10.72.20.10:22" ' + key + ' cs2-runner-management'
old = p.read_text()
if not any(key in entry for entry in old.splitlines()):
    with p.open('a') as f: f.write('\n'+line+'\n')
"""
        mgmt.execution("python3 -c " + shlex.quote(enrollment) + " " + shlex.quote(material))
        expected = cfg["machine_id_sha256"]
        if not re.fullmatch(r"[0-9a-f]{64}", expected):
            raise RuntimeError("Invalid Management machine identity.")
        network_service(r"""
    $ssh="$env:SystemRoot\System32\OpenSSH\ssh.exe"
    $output=@(& $ssh -F none -n -T -p 52221 -i 'D:\CS2Deployment\management-ssh.key' -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -o StrictHostKeyChecking=yes -o UpdateHostKeys=no -o GlobalKnownHostsFile=none -o UserKnownHostsFile=D:/CS2Deployment/management-known-hosts -o ConnectTimeout=8 cs2admin@127.0.0.1 'sha256sum /etc/machine-id' 2>&1)
    if ($LASTEXITCODE -ne 0) { $output | ForEach-Object { Write-Result $_ }; throw 'Dedicated runner-to-Management SSH login failed.' }
    if ((([string]$output[0]).Trim() -split '\s+')[0] -cne '""" + expected + r"""') { throw 'Management machine identity mismatch.' }
    Write-Result 'PASS: actual runner-to-Management SSH login.'
""", deploy)
        print("PASS: original EC2 key untouched; dedicated Management access verified.", flush=True)
    finally:
        primary_error = sys.exc_info()[1]
        try:
            if started:
                shutdown_bound_guest(settings, "management")
                print("PASS: Management VM powered off.", flush=True)
        except Exception as cleanup_error:
            if primary_error is None:
                raise
            print(f"ERROR: VM cleanup incomplete: {cleanup_error}",
                  file=sys.stderr, flush=True)
            if hasattr(primary_error, "add_note"):
                primary_error.add_note(str(cleanup_error))
        finally:
            lock.close()


def configure_service_inputs(mgmt, stage):
    # External settings must be real. No secrets go in arguments, Git, reports, or terminal output.
    from uuid import UUID
    def safe(value):
        if not value or any(c in value for c in "\r\n\x00'\\"):
            raise ValueError("Invalid or unsupported dotenv value; use a real single-line credential.")
        return value
    if stage == "bootstrap":
        print("Provide the real external SMTP settings and choose a Grafana admin password.")
        smtp_host = input("SMTP hostname: ").strip()
        smtp_port = "587"  # Existing Terraform egress and both applications use STARTTLS on 587.
        smtp_user = input("SMTP user: ").strip()
        smtp_password = getpass.getpass("SMTP password: ")
        sender = input("SMTP sender address: ").strip()
        recipient = input("Operations recipient address: ").strip()
        grafana_password = getpass.getpass("Grafana admin password (at least 12 characters): ")
        if not re.fullmatch(r"[A-Za-z0-9.-]+", smtp_host) or not smtp_port.isdecimal() or not 1 <= int(smtp_port) <= 65535 or len(grafana_password) < 12:
            raise ValueError("Invalid SMTP host, port or Grafana password.")
        if not all(re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", e) for e in (sender, recipient)):
            raise ValueError("Provide real sender and recipient addresses.")
        shared = {"SMTP_USER": safe(smtp_user), "SMTP_PASSWORD": safe(smtp_password), "SMTP_FROM": safe(sender), "OPS_EMAIL": safe(recipient)}
        payload = {"monitoring.env": {**shared, "SMTP_HOST": smtp_host+":"+smtp_port, "MONITORING_BIND_IP":"10.72.10.10",
                                       "GRAFANA_ROOT_URL":"http://monitoring.cs2.internal:3000", "GRAFANA_ADMIN_PASSWORD": safe(grafana_password), "SHUFFLE_WEBHOOK_URL":""},
                   "shuffle.env": {**shared, "SMTP_HOST":smtp_host, "SMTP_PORT":smtp_port, "SOAR_BIND_IP":"10.72.20.10",
                                   "SHUFFLE_OPENSEARCH_PASSWORD":"Aa1!"+secrets.token_urlsafe(28), "SHUFFLE_ENCRYPTION_MODIFIER":secrets.token_hex(32),
                                   "RESPONDER_TOKEN":secrets.token_hex(32), "SHUFFLE_WORKFLOW_ID":"", "SHUFFLE_API_KEY":""}}
    else:
        workflow = str(UUID(input("Initialized private Shuffle workflow UUID: ").strip()))
        hook = input("Actual private Shuffle webhook URL: ").strip()
        prefix = "http://10.72.20.10:3001/api/v1/hooks/"
        if not hook.startswith(prefix): raise ValueError("Expected the actual private CS2 webhook URL.")
        UUID(hook[len(prefix):].removeprefix("webhook_"))
        token = safe(getpass.getpass("Shuffle API key: "))
        payload = {"monitoring.env":{"SHUFFLE_WEBHOOK_URL":hook},
                   "shuffle.env":{"SHUFFLE_WORKFLOW_ID":workflow,"SHUFFLE_API_KEY":token}}
    remote = r"""
import json, os, sys, tempfile
from pathlib import Path
os.umask(0o077)
root = Path.home()/'.config'/'innovatech-cs2'
if not root.is_dir() or root.is_symlink(): raise SystemExit('Existing Management config directory is required')
mode = sys.argv[1]
values = json.load(sys.stdin)
outputs = {}
for name, data in values.items():
    if name not in ('monitoring.env','shuffle.env'): raise SystemExit('Invalid target')
    p = root/name
    if p.is_symlink() or (p.exists() and (not p.is_file() or p.stat().st_uid != os.getuid() or p.stat().st_mode & 0o077)):
        raise SystemExit('Unexpected protected settings permissions')
    if mode == 'bootstrap':
        if p.exists(): raise SystemExit('Existing service settings preserved; use final mode after initialization')
        outputs[p] = "# Managed by CS2 protected deployment settings\n" + ''.join(k+"='"+v+"'\n" for k,v in data.items())
    else:
        if not p.is_file(): raise SystemExit('Initialize the protected bootstrap settings first')
        lines = p.read_text().splitlines(); seen = set(); result = []
        for line in lines:
            k,sep,v = line.partition('=')
            if k in data and sep:
                if k in seen: raise SystemExit('Duplicate setting')
                seen.add(k); result.append(k+"='"+data[k]+"'")
            else: result.append(line)
        result.extend(k+"='"+v+"'" for k,v in data.items() if k not in seen)
        outputs[p] = '\n'.join(result)+'\n'
with tempfile.TemporaryDirectory(dir=root) as stage:
    for p,text in outputs.items(): (Path(stage)/p.name).write_text(text)
    for p in outputs: os.replace(Path(stage)/p.name,p)
print('PASS: protected external service settings saved; values not displayed.')
"""
    subprocess.run([*mgmt.args, "python3 -c " + shlex.quote(remote) + " " + stage],
                   input=json.dumps(payload).encode("utf-8"), check=True, timeout=30)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--resource-root", type=Path)
    parser.add_argument("--install-local-peer", choices=ROLES)
    parser.add_argument("--expected-public-key")
    parser.add_argument("--clients-only", action="store_true")
    parser.add_argument("--gateway-ip", type=ipaddress.IPv4Address)
    parser.add_argument("--gateway-public-key")
    parser.add_argument("--prepare-access", action="store_true")
    parser.add_argument("--configure-services", choices=("bootstrap", "final"))
    args = parser.parse_args()
    if args.prepare_access or args.configure_services:
        if not args.resource_root or args.install_local_peer or args.clients_only or (args.prepare_access and args.configure_services):
            parser.error("Select one local Management preparation operation with --resource-root.")
        prepare_management(args.resource_root, args.configure_services)
        return
    if not args.gateway_ip or not args.gateway_ip.is_global or not WG_KEY.fullmatch(args.gateway_public_key or ""):
        parser.error("Use the verified CS2 public Gateway IPv4 and WireGuard public key.")
    if args.install_local_peer:
        if os.name != "posix" or os.geteuid() != 0 or not WG_KEY.fullmatch(args.expected_public_key or ""):
            parser.error("Local peer installation requires Linux root and a verified public peer.")
        subprocess.run([sys.executable, "-c", INSTALLER, args.expected_public_key],
                       input=render_peer(args.install_local_peer, str(args.gateway_ip), args.gateway_public_key),
                       text=True, check=True, timeout=30)
        return
    if not args.resource_root:
        parser.error("Provide --resource-root for Windows guest provisioning.")
    root = args.resource_root.resolve()
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8-sig"))
    cloud = json.loads((root / "cloud-hosts.json").read_text(encoding="utf-8-sig"))
    if manifest.get("project") != "innovatech-cs2-script2" or cloud.get("gateway_public_ip") != str(args.gateway_ip):
        parser.error("The resource manifest and verified Gateway address must match.")
    keys = json.loads((root / "vpn-public-keys.json").read_text(encoding="utf-8-sig"))
    if keys.keys() != set(ROLES) or len(set(keys.values())) != len(ROLES) or not all(WG_KEY.fullmatch(key) for key in keys.values()):
        parser.error("The local resource manifest must record three distinct WireGuard public peers.")
    settings = json.loads((root / "settings.json").read_text(encoding="utf-8-sig"))["management"]
    if not settings["ssh_target"].endswith("@127.0.0.1"):
        parser.error("The managed guests must use loopback-only VirtualBox SSH forwarding.")
    for role in (ROLES[1:] if args.clients_only else ROLES):
        content = render_peer(role, str(args.gateway_ip), args.gateway_public_key)
        port = manifest["vms"][role]["ssh_port"]
        remote = f"sudo -n python3 -c {shlex.quote(INSTALLER)} {shlex.quote(keys[role])}"
        command = ["ssh", "-F", "none", "-p", str(port), "-o", "BatchMode=yes", "-o", "ConnectTimeout=6",
                   "-o", "StrictHostKeyChecking=yes", "-o", f'UserKnownHostsFile="{settings["known_hosts_file"]}"',
                   "-o", "GlobalKnownHostsFile=none", "-o", "IdentitiesOnly=yes", "-i", settings["identity_file"],
                   "--", settings["ssh_target"], remote]
        subprocess.run(command, input=content.encode("ascii"), check=True, timeout=30)
        print(f"{role}: persistent WireGuard configuration installed with its existing private key.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        sys.exit(f"CS2 VPN configuration failed ({type(error).__name__}).")
