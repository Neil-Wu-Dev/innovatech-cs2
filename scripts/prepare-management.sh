#!/usr/bin/env bash
set -euo pipefail
umask 077

repo=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
config="$HOME/.config/innovatech-cs2"
venv="$HOME/.local/share/innovatech-cs2/venv"
mkdir -p "$config" "$(dirname "$venv")"

if [[ ! -e "$config/hosts.yml" ]]; then
    install -m 600 "$repo/ansible/inventory/hosts.yml.example" "$config/hosts.yml"
fi

if ! command -v rsync >/dev/null || ! command -v dig >/dev/null || ! command -v wg-quick >/dev/null || ! dpkg-query -W -f='${Status}' python3-venv 2>/dev/null | grep -q '^install ok installed$'; then
    sudo -n apt-get update
    sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends rsync dnsutils python3-venv wireguard-tools
fi
if [[ ! -x "$venv/bin/python" ]]; then
    python3 -m venv "$venv"
fi
"$venv/bin/python" -m pip --disable-pip-version-check --no-cache-dir install -r "$repo/ansible/requirements.txt"
"$venv/bin/ansible-galaxy" collection install -r "$repo/ansible/requirements.yml"

export ANSIBLE_CONFIG="$repo/ansible/ansible.cfg"
"$venv/bin/ansible-inventory" -i "$config/hosts.yml" --graph
for play in gateway stacks bootstrap verify; do
    "$venv/bin/ansible-playbook" -i "$config/hosts.yml" --syntax-check "$repo/ansible/playbooks/$play.yml"
done
