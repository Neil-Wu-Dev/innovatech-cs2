#!/usr/bin/env bash
set -euo pipefail
umask 077
cfg="$HOME/.config/innovatech-cs2"
venv="$HOME/.local/share/innovatech-cs2/venv"
ec2_key="$HOME/.ssh/innovatech-cs2"
case ${1:-} in
  preflight)
    for program in ansible-playbook ansible-inventory; do test -x "$venv/bin/$program"; done
    for program in python3 tar flock ssh-keygen ssh-keyscan ssh curl dig wg sudo; do command -v "$program" >/dev/null; done
    for input in "$cfg/hosts.yml" "$cfg/gateway-wg0.conf" "$cfg/monitoring.env" "$cfg/shuffle.env" "$ec2_key"; do
      [[ -f "$input" && -r "$input" ]] || { echo "Missing Management VM input: $input" >&2; exit 1; }
      [[ $(stat -c %a -- "$input") == 600 ]] || { echo "Expected mode 0600: $input" >&2; exit 1; }
    done
    peer=$(awk '$1 == "PrivateKey" && $2 == "=" {print $3}' "$cfg/gateway-wg0.conf" | wg pubkey)
    sudo -n wg show wg0 peers | grep -Fxq "$peer"
    "$venv/bin/ansible-inventory" -i "$cfg/hosts.yml" --graph >/dev/null
    ssh-keygen -y -P '' -f "$ec2_key" | awk '{print $1, $2}'
    exit
    ;;
  deploy) ;;
  *) echo 'Expected preflight or deploy.' >&2; exit 1 ;;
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

pin_host "$gateway_public" "${targets[0]#* }"
ansible "$release/ansible/playbooks/gateway.yml" -l gateway \
  -e "ansible_host=$gateway_public" -e "cs2_gateway_wg_source=$cfg/gateway-wg0.conf"

# Use the pre-provisioned Management peer. Only its runtime endpoint is refreshed.
peer=$(awk '$1 == "PrivateKey" && $2 == "=" {print $3}' "$cfg/gateway-wg0.conf" | wg pubkey)
sudo -n wg show wg0 peers | grep -Fxq "$peer"
sudo -n wg set wg0 peer "$peer" endpoint "$gateway_public:51820"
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
ansible "$release/ansible/playbooks/stacks.yml" "${overlay[@]}" -l monitoring,soar \
  -e "cs2_stack_env_dir=$cfg"
ansible "$release/ansible/playbooks/bootstrap.yml" "${overlay[@]}" -l gateway,monitoring,soar
ansible "$release/ansible/playbooks/verify.yml" "${overlay[@]}" -l gateway,monitoring,soar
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
