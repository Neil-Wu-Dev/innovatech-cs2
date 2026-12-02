#!/usr/bin/env bash
set -euo pipefail
umask 077
cfg="$HOME/.config/innovatech-cs2"
venv="$HOME/.local/share/innovatech-cs2/venv"
ec2_key="$HOME/.ssh/innovatech-cs2"
mode=${1:-}
# Network bootstrap does not require the future application secrets.
if [[ $mode == gateway-bootstrap ]]; then
  shift
  [[ $(id -u) == 0 && $(hostname) == ip-10-72-0-10 && $# == 3 ]] || exit 1
  if ! command -v wg >/dev/null; then
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends wireguard-tools
  fi
  python3 - "$@" <<'PY_GATEWAY'
import os, re, subprocess, sys, tempfile
from pathlib import Path
os.umask(0o077)
peers = sys.argv[1:]
if len(set(peers)) != 3 or not all(re.fullmatch(r"[A-Za-z0-9+/]{43}=", p) for p in peers):
    raise SystemExit("Invalid CS2 public peers")
d = Path("/etc/wireguard"); d.mkdir(mode=0o700, exist_ok=True)
k = d / "cs2-script2.key"; c = d / "wg0.conf"
if k.is_symlink() or c.is_symlink():
    raise SystemExit("Refusing redirected WireGuard files")
previous = c.read_text() if c.exists() else None
if previous is not None and not previous.startswith(("# Managed by CS2 Gateway\n", "# CS2 Script 2 managed\n")):
    raise SystemExit("Existing unmanaged Gateway configuration; refusing overwrite")
if not k.exists():
    if previous is not None: raise SystemExit("Existing config without its persistent key")
    with k.open("x") as f:
        f.write(subprocess.check_output(["wg", "genkey"], text=True))
key = k.read_text().strip()
if k.stat().st_uid != 0 or k.stat().st_mode & 0o077 or not re.fullmatch(r"[A-Za-z0-9+/]{43}=", key):
    raise SystemExit("Insecure or invalid existing Gateway key")
if previous is not None and f"PrivateKey = {key}\n" not in previous:
    raise SystemExit("Existing Gateway key mismatch")
peer_addresses = ("10.73.0.4", "10.73.0.2", "10.73.0.3")
if previous is not None:
    allowed = re.findall(r"(?m)^\s*AllowedIPs\s*=\s*(.+)$", previous)
    if any(entry.strip() not in {f"{ip}/32" for ip in peer_addresses} for entry in allowed):
        raise SystemExit("Existing Gateway has peers outside the three managed addresses")
public = subprocess.check_output(["wg", "pubkey"], input=key+"\n", text=True).strip()
if public in peers: raise SystemExit("Gateway and client keys must differ")
content = "# Managed by CS2 Gateway\n[Interface]\nAddress = 10.73.0.1/24\nListenPort = 51820\nPrivateKey = " + key + "\n"
rules = [
    "-i %i -o %i -j DROP",
    "-i %i -o %i -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
    *[f"-i %i -o %i -s 10.73.0.4/32 -d {ip}/32 -p tcp --dport 22 -j ACCEPT" for ip in peer_addresses[1:]],
]
content += "PostUp = " + "; ".join("iptables -w -I FORWARD 1 " + rule for rule in rules) + "\n"
content += "PostDown = " + "; ".join("iptables -w -D FORWARD " + rule for rule in reversed(rules)) + "\n"
for ip, peer in zip(peer_addresses, peers):
    content += f"\n[Peer]\nPublicKey = {peer}\nAllowedIPs = {ip}/32\n"
active = subprocess.run(["systemctl", "is-active", "--quiet", "wg-quick@wg0"]).returncode == 0
if not active and subprocess.run(["ip", "link", "show", "wg0"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
    raise SystemExit("Unmanaged Gateway wg0 interface")
with tempfile.TemporaryDirectory(dir=d) as stage:
    candidate = Path(stage)/"wg0.conf"; candidate.write_text(content)
    subprocess.run(["wg-quick", "strip", str(candidate)], stdout=subprocess.DEVNULL, check=True)
    if previous != content:
        os.replace(candidate, c)
    try:
        if active and previous != content:
            subprocess.run(["systemctl", "restart", "wg-quick@wg0"], check=True)
        subprocess.run(["systemctl", "start", "wg-quick@wg0"], check=True)
        if set(subprocess.check_output(["wg", "show", "wg0", "peers"], text=True).split()) != set(peers):
            raise RuntimeError("Gateway peer reconciliation failed")
        subprocess.run(["systemctl", "enable", "wg-quick@wg0"], check=True)
    except Exception:
        if previous != content:
            if previous is None:
                subprocess.run(["systemctl", "stop", "wg-quick@wg0"], check=False)
                c.unlink(missing_ok=True)
            else:
                candidate.write_text(previous); os.replace(candidate, c)
                if active: subprocess.run(["systemctl", "restart", "wg-quick@wg0"], check=False)
        raise
print(public)
PY_GATEWAY
  exit
fi
if [[ $mode == prepare-peer ]]; then
  [[ $(hostname) == cs2-management ]] || exit 1
  mkdir -p -m 700 "$HOME/.ssh"
  if [[ ! -e $ec2_key && ! -e $ec2_key.pub ]]; then
    ssh-keygen -q -t ed25519 -N '' -f "$ec2_key"
  fi
  [[ -f $ec2_key && ! -L $ec2_key && $(stat -c %a "$ec2_key") == 600 ]] || exit 1
  ssh-keygen -y -P '' -f "$ec2_key" | awk '{print $1, $2}'
  sudo -n sh -c 'wg pubkey < /etc/wireguard/cs2-script2.key'
  exit
fi
validate_inputs() {
  local inputs=("$cfg/hosts.yml" "$cfg/shuffle.env" "$ec2_key")
  if [[ $mode == deploy || $mode == preflight ]]; then inputs+=("$cfg/monitoring.env"); fi
  for input in "${inputs[@]}"; do
    [[ -f "$input" && ! -L "$input" && -r "$input" ]] || { echo "Missing protected Management VM input: $input" >&2; exit 1; }
    [[ $(stat -c %a -- "$input") == 600 ]] || { echo "Expected mode 0600: $input" >&2; exit 1; }
  done
  python3 - "$cfg" "$mode" <<'PY'
from pathlib import Path
import re
import sys
from uuid import UUID

root = Path(sys.argv[1])

def read(name, required):
    values = {}
    for line in (root / name).read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep or not re.fullmatch(r"[A-Z_][A-Z_0-9]*", key) or key in values:
            raise SystemExit(f"{name}: malformed or duplicate setting.")
        values[key] = value.strip().strip("\"'")
    for key in required:
        value = values.get(key, "")
        if not value or value.upper().startswith("REPLACE") or value.lower().endswith(".invalid"):
            raise SystemExit(f"{name}: missing protected setting {key}.")
    return values

smtp = ("SMTP_HOST", "SMTP_USER", "SMTP_PASSWORD", "SMTP_FROM", "OPS_EMAIL")
complete = sys.argv[2] in {"deploy", "preflight"}
monitoring = read("monitoring.env", (*smtp, "GRAFANA_ADMIN_PASSWORD", "SHUFFLE_WEBHOOK_URL")) if complete else {}
shuffle = read("shuffle.env", (*smtp, "SHUFFLE_OPENSEARCH_PASSWORD", "SHUFFLE_ENCRYPTION_MODIFIER",
                             "RESPONDER_TOKEN", *(("SHUFFLE_WORKFLOW_ID", "SHUFFLE_API_KEY") if complete else ())))
if monitoring.get("MONITORING_BIND_IP", "10.72.10.10") != "10.72.10.10" or shuffle.get("SOAR_BIND_IP", "10.72.20.10") != "10.72.20.10":
    raise SystemExit("Service binding must match the CS2 private interfaces.")
smtp_host = re.fullmatch(r"[A-Za-z0-9_.-]+:([0-9]+)", monitoring.get("SMTP_HOST", "localhost:587"))
port = shuffle.get("SMTP_PORT", "587")
if (not smtp_host or not 1 <= int(smtp_host[1]) <= 65535 or not re.fullmatch(r"[A-Za-z0-9_.-]+", shuffle["SMTP_HOST"])
        or not port.isdecimal() or not 1 <= int(port) <= 65535):
    raise SystemExit("Configure the STARTTLS host and port for both services.")
if not re.fullmatch(r"[0-9A-Fa-f]{64}", shuffle["RESPONDER_TOKEN"]):
    raise SystemExit("The responder token must be a protected 32-byte hexadecimal value.")
if not complete:
    raise SystemExit(0)
url = monitoring["SHUFFLE_WEBHOOK_URL"]
prefix = "http://10.72.20.10:3001/api/v1/hooks/"
try:
    if not url.startswith(prefix):
        raise ValueError
    UUID(url[len(prefix):].removeprefix("webhook_"))
    UUID(shuffle["SHUFFLE_WORKFLOW_ID"])
except ValueError:
    raise SystemExit("Use the configured private Shuffle webhook and workflow UUIDs.") from None
PY
}
case $mode in
  preflight|preflight-bootstrap)
    for program in ansible-playbook ansible-inventory ansible-doc; do
      test -x "$venv/bin/$program" || { echo "Missing deployment Ansible executable: $program" >&2; exit 1; }
    done
    for program in python3 tar flock ssh-keygen ssh-keyscan ssh curl dig wg sudo rsync; do
      command -v "$program" >/dev/null || { echo "Missing Management deployment command: $program" >&2; exit 1; }
    done
    for module in ansible.posix.synchronize community.docker.docker_compose_v2; do
      "$venv/bin/ansible-doc" -t module "$module" >/dev/null 2>&1 ||
        { echo "Missing Ansible collection module: $module" >&2; exit 1; }
    done
    validate_inputs
    "$venv/bin/ansible-inventory" -i "$cfg/hosts.yml" --graph >/dev/null
    ssh-keygen -y -P '' -f "$ec2_key" | awk '{print $1, $2}'
    exit
    ;;
  deploy|bootstrap-soar) validate_inputs ;;
  network) ;;
  *) echo 'Expected a CS2 service preflight or rollout mode.' >&2; exit 1 ;;
esac

release=$(pwd -P)
[[ $release =~ ^/tmp/innovatech-cs2\.[A-Za-z0-9]{10}$ ]] || exit 1
state="$HOME/.local/state/innovatech-cs2"
mkdir -p "$state"
exec 9>"$state/cloud-deployment.lock"
flock -w 120 9
known="$release/verified-known-hosts"
touch "$known"

# Resolve the scope-checked Terraform outputs before making any SSH connection to EC2.
readarray -t targets < <(python3 - <<'PY'
import ipaddress
import json
import re

with open("ec2.json", encoding="utf-8") as file:
    cfg = json.load(file)
public = ipaddress.IPv4Address(cfg["gateway_public_ip"])
if not public.is_global:
    raise SystemExit("Expected the CS2 public gateway IPv4 address")
expected = {"gateway": "10.72.0.10", "monitoring": "10.72.10.10", "soar": "10.72.20.10"}
if set(cfg["hosts"]) != set(expected):
    raise SystemExit("Expected exactly three CS2 AWS hosts")
for name, ip in expected.items():
    host = cfg["hosts"][name]
    fingerprints = host["fingerprints"]
    if host["ip"] != ip or not fingerprints or not all(
        re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", entry) for entry in fingerprints
    ):
        raise SystemExit(f"Unexpected IP or SSH fingerprint for {name}")
    print(ip, *fingerprints)
print(public)
PY
)
[[ ${#targets[@]} == 4 ]] || exit 1
gateway_public=${targets[3]}

pin_host() {
  local endpoint=$1 expected=$2 key fingerprint
  for _ in {1..24}; do
    while IFS= read -r key; do
      fingerprint=$(ssh-keygen -lf - -E sha256 <<< "$key" | awk '{print $2}') || continue
      if [[ " $expected " == *" $fingerprint "* ]]; then
        printf '%s\n' "$key" >> "$known"
        return 0
      fi
    done < <(ssh-keyscan -T 3 -t ed25519,ecdsa,rsa "$endpoint" 2>/dev/null)
    sleep 5
  done
  echo "Could not authenticate the EC2 host key at $endpoint." >&2
  return 1
}

export ANSIBLE_CONFIG="$release/ansible/ansible.cfg"
export ANSIBLE_HOST_KEY_CHECKING=True
export ANSIBLE_SSH_CONTROL_PATH_DIR="$release/ssh-control"
mkdir -m 700 "$ANSIBLE_SSH_CONTROL_PATH_DIR"
ssh_vars=$(python3 -c 'import json, sys; print(json.dumps({"ansible_ssh_common_args": sys.argv[1], "ansible_ssh_private_key_file": sys.argv[2]}))' \
  "-o StrictHostKeyChecking=yes -o UserKnownHostsFile=$known -o GlobalKnownHostsFile=/dev/null -o IdentitiesOnly=yes -o BatchMode=yes" "$ec2_key")
ansible() {
  "$venv/bin/ansible-playbook" -i "$cfg/hosts.yml" "$@" -e "$ssh_vars"
}

sudo -n systemctl is-active --quiet wg-quick@wg0
sudo -n wg show wg0 peers | grep -Eq '^[A-Za-z0-9+/]{43}=$'
for item in "${targets[@]:0:3}"; do
  pin_host "${item%% *}" "${item#* }"
done

cat > "$release/cloud-inventory.yml" <<'EOF'
all:
  hosts:
    gateway:
      ansible_host: 10.72.0.10
    monitoring:
      ansible_host: 10.72.10.10
    soar:
      ansible_host: 10.72.20.10
EOF
overlay=(-i "$release/cloud-inventory.yml")
ansible "$release/ansible/playbooks/gateway.yml" "${overlay[@]}" -l gateway
for host in gateway monitoring soar; do
  "$venv/bin/ansible" -i "$cfg/hosts.yml" "${overlay[@]}" "$host" -e "$ssh_vars" -m ansible.builtin.ping
 done
if [[ $mode == network ]]; then
  [[ $(dig @10.73.0.1 +timeout=4 +tries=1 +short monitoring.cs2.internal A) == 10.72.10.10 ]]
  printf 'Private VPN, SSH, Ansible and DNS verified.\n'
  exit
fi
ansible "$release/ansible/playbooks/stacks.yml" "${overlay[@]}" -l soar \
  -e "cs2_stack_env_dir=$cfg"
if [[ $mode == bootstrap-soar ]]; then
  for attempt in {1..30}; do
    if curl -fsS --noproxy '*' --max-time 8 'http://10.72.20.10:3001/api/v1/checkusers' >/dev/null; then break; fi
    [[ $attempt != 30 ]] || { echo 'Private Shuffle bootstrap endpoint failed readiness.' >&2; exit 1; }
    sleep 5
  done
  printf 'Private Shuffle bootstrap endpoint is reachable.\n'
  exit
fi
for attempt in {1..20}; do
  if curl -fsS --max-time 8 'http://10.72.20.10:3001/api/v1/checkusers' |
    python3 -c 'import json, sys; data = json.load(sys.stdin); sys.exit(0 if data.get("success") and data.get("reason") == "redirect" else 1)' 2>/dev/null; then
    break
  fi
  [[ $attempt != 20 ]] || { echo 'Shuffle is not initialized or ready.' >&2; exit 1; }
  sleep 5
done
python3 "$release/shuffle/workflows/build_import.py" --reconcile "$cfg"
ansible "$release/ansible/playbooks/stacks.yml" "${overlay[@]}" -l monitoring \
  -e "cs2_stack_env_dir=$cfg"
ansible "$release/ansible/playbooks/bootstrap.yml" "${overlay[@]}" -l gateway,monitoring,soar
ansible "$release/ansible/playbooks/verify.yml" "${overlay[@]}" -l gateway,monitoring,soar
# Local guests are provisioned by the on-demand test controller, not the cloud rollout.
# Require real service readiness before provisioning API authentication material.
for url in http://10.72.10.10:3000/api/health http://10.72.10.10:3100/ready http://10.72.10.10:9090/-/ready; do
  for attempt in {1..24}; do
    if curl --noproxy '*' -fsS --max-time 8 "$url" >/dev/null; then break; fi
    [[ $attempt != 24 ]] || { echo "Private service not ready: $url" >&2; exit 1; }
    sleep 5
  done
done
# Protect test authentication material on the controller; only create a Viewer token when absent.
python3 - "$cfg" <<'PY_READERS'
import base64, json, os, sys, tempfile
from pathlib import Path
from urllib.request import build_opener, ProxyHandler, Request
os.umask(0o077)
root = Path(sys.argv[1]); opener = build_opener(ProxyHandler({}))
def read(name):
    p = root/name
    if p.is_symlink() or p.stat().st_mode & 0o077: raise SystemExit('Unsafe application input')
    return {k:v.strip().strip("\"'") for k,v in (line.split('=',1) for line in p.read_text().splitlines() if '=' in line and not line.startswith('#'))}
def save(name, value):
    p=root/name
    if p.is_symlink() or (p.exists() and (p.stat().st_uid != os.getuid() or p.stat().st_mode & 0o077)):
        raise SystemExit('Unsafe API header file')
    with tempfile.TemporaryDirectory(dir=root) as stage:
        q=Path(stage)/name; q.write_text(value+'\n'); os.replace(q,p)
def request(path, header, method='GET', payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    with opener.open(Request('http://10.72.10.10:3000'+path, data, {'Authorization':header,'Content-Type':'application/json'}, method=method), timeout=12) as res:
        return json.load(res)
mon=read('monitoring.env'); soar=read('shuffle.env')
admin='Basic '+base64.b64encode(('admin:'+mon['GRAFANA_ADMIN_PASSWORD']).encode()).decode()
header=root/'grafana.headers'
if header.exists():
    if header.is_symlink() or header.stat().st_mode & 0o077 or header.stat().st_uid != os.getuid(): raise SystemExit('Unsafe existing Grafana header')
    auth=header.read_text().strip().removeprefix('Authorization: ')
    if not auth.startswith('Bearer '): raise SystemExit('Expected protected Grafana Viewer bearer token')
else:
    result=request('/api/serviceaccounts/search?query=cs2-e2e-reader',admin)
    found=[entry for entry in result.get('serviceAccounts',[]) if entry.get('name')=='cs2-e2e-reader']
    if len(found)>1: raise SystemExit('Ambiguous Grafana service account')
    sa=found[0] if found else request('/api/serviceaccounts',admin,'POST',{'name':'cs2-e2e-reader','role':'Viewer','isDisabled':False})
    if sa.get('role')!='Viewer' or sa.get('isDisabled'): raise SystemExit('Expected an enabled Grafana Viewer account')
    tokens=request(f"/api/serviceaccounts/{int(sa['id'])}/tokens",admin)
    if any(t.get('name')=='cs2-e2e-reader' for t in tokens): raise SystemExit('Existing Viewer token requires explicit recovery; not replacing it')
    token=request(f"/api/serviceaccounts/{int(sa['id'])}/tokens",admin,'POST',{'name':'cs2-e2e-reader'})['key']
    auth='Bearer '+token
    request('/api/datasources/uid/cs2-loki',auth)
    save('grafana.headers','Authorization: '+auth)
request('/api/datasources/uid/cs2-prom',auth)
save('shuffle.headers','Authorization: Bearer '+soar['SHUFFLE_API_KEY'])
print('Protected real Grafana Viewer and Shuffle read headers verified.')
PY_READERS
bash "$release/tests/e2e/private-health.sh"
curl -fsS --max-time 15 'http://monitoring.cs2.internal:9090/api/v1/query?query=up' |
  python3 -c 'import json, sys; assert json.load(sys.stdin)["status"] == "success"'
curl -fsS --max-time 15 'http://soar.cs2.internal:3001/api/v1/checkusers' |
  python3 -c 'import json, sys; r = json.load(sys.stdin); sys.exit(0 if r.get("success") and r.get("reason") == "redirect" else "Shuffle initialization is pending")'
for _ in {1..8}; do
  if curl -fsS --max-time 8 --get 'http://monitoring.cs2.internal:9090/api/v1/query' \
    --data-urlencode 'query=cs2_shuffle_execution_api_up == 1' |
    python3 -c 'import json, sys; sys.exit(0 if json.load(sys.stdin)["data"]["result"] else 1)'; then
    printf 'CS2 cloud service rollout and private health checks passed.\n'
    exit 0
  fi
  sleep 10
done
printf 'CS2 stacks are running, but the Shuffle workflow execution API could not be verified.\n' >&2
exit 1
