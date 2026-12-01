"""Shared execution, AWS discovery and pinned Management VM diagnostics."""
import argparse
import ipaddress
import json
from pathlib import Path
import re
import shlex
import time
import urllib.parse

from .auth import ACCOUNT, PREFIX, REGION, EvidenceError, authenticate
from .report import Run
from .vm import CONFIG, ROOT, command, inventory, load_settings, selected

HOSTS = {"gateway": "10.72.0.10", "monitoring": "10.72.10.10", "soar": "10.72.20.10"}
SERVICES = {"monitoring": {3000: "/api/health", 3100: "/ready", 9090: "/-/ready"},
            "soar": {3001: "/api/v1/checkusers"}}
ANSIBLE_HOSTS = {"linux": "linux-vm", "windows": "windows-vm"}


class Missing(EvidenceError):
    """A missing prerequisite or insufficient evidence."""


class Mismatch(EvidenceError):
    """Observed behavior contradicts the expected contract."""


def step(run, number, function, filename):
    started = time.monotonic()
    run.log(f"Running {run.results[number - 1]['id']} | {run.results[number - 1]['name']}")
    try:
        message, evidence = function()
    except Missing as exc:
        run.result(number, "NOT VERIFIED", str(exc), started)
    except Mismatch as exc:
        run.result(number, "FAIL", str(exc), started)
    except EvidenceError as exc:
        run.result(number, "ERROR", str(exc), started)
    else:
        records = run.evidence[filename]["records"]
        run.save(filename, [*records, evidence])
        run.result(number, "PASS", message, started)


def aws_hosts(aws):
    names = ",".join(f"{PREFIX}-{role}" for role in HOSTS)
    rows = aws("ec2", "describe-instances", "--filters", f"Name=tag:Project,Values={PREFIX}",
               f"Name=tag:Name,Values={names}", "Name=instance-state-name,Values=running")
    found = {}
    for reservation in rows["Reservations"]:
        if reservation.get("OwnerId") != ACCOUNT:
            raise Mismatch("The EC2 reservation is outside the CS2 account.")
        for item in reservation["Instances"]:
            tags = {tag["Key"]: tag["Value"] for tag in item.get("Tags", [])}
            role = tags.get("Name", "").removeprefix(PREFIX + "-")
            if role not in HOSTS or role in found or tags.get("Project") != PREFIX:
                raise Mismatch("EC2 discovery returned an unexpected or ambiguous CS2 instance.")
            if item.get("PrivateIpAddress") != HOSTS[role]:
                raise Mismatch(f"{role} private address differs from the Terraform topology.")
            found[role] = item
    if found.keys() != HOSTS.keys() or len({item.get("VpcId") for item in found.values()}) != 1:
        raise Missing("One running CS2 instance per role in a single VPC is required.")
    return found


class Management:
    def __init__(self, settings):
        cfg = settings.get("management", {})
        target = cfg.get("ssh_target", "")
        fingerprint = cfg.get("machine_id_sha256", "")
        if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*", target) or not re.fullmatch(r"[a-f0-9]{64}", fingerprint):
            raise Missing("Configure the Management VM SSH target and expected machine ID hash.")
        known_hosts = cfg.get("known_hosts_file", "")
        if not known_hosts or any(char in known_hosts for char in '\r\n"'):
            raise Missing("Configure a dedicated Management VM known_hosts file.")
        self.args = ["ssh", "-F", "none", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
                     "-o", "StrictHostKeyChecking=yes", "-o", f'UserKnownHostsFile="{known_hosts}"',
                     "-o", "GlobalKnownHostsFile=none", "-T"]
        if cfg.get("identity_file"):
            self.args += ["-i", cfg["identity_file"], "-o", "IdentitiesOnly=yes"]
        self.args += ["--", target]
        self.fingerprint = fingerprint
        self.inventory = cfg.get("ansible_inventory", "")
        identity = self.execution("sha256sum /etc/machine-id").split()
        if not identity or identity[0] != self.fingerprint:
            raise Mismatch("SSH host did not match the pinned Management VM identity.")

    def execution(self, script):
        return command(*self.args, script, timeout=30)

    def route(self, address):
        destination = str(ipaddress.IPv4Address(address))
        routes = json.loads(self.execution(f"ip -j route get {destination}"))
        route = routes[0]
        return {key: route[key] for key in ("dst", "dev", "prefsrc", "gateway") if key in route}

    def http(self, role, port, path, query=None, *, decode=True):
        if role not in SERVICES or port not in SERVICES[role]:
            raise Mismatch("Service is outside the CS2 test scope.")
        address = HOSTS[role]
        if self.route(address).get("dev") != "wg0":
            raise Mismatch(f"{role} does not route through the Management VM's WireGuard interface.")
        suffix = "?" + urllib.parse.urlencode(query) if query else ""
        url = shlex.quote(f"http://{address}:{port}{path}{suffix}")
        data, _, status = self.execution(
            f"curl --noproxy '*' --proto '=http' -fsS --max-time 8 --max-filesize 1048576 -w '\\n%{{http_code}}' {url}"
        ).rpartition("\n")
        if not re.fullmatch(r"2[0-9]{2}", status):
            raise Mismatch(f"{role} service did not return HTTP 2xx.")
        return json.loads(data) if decode else data

    def guest(self, role, *, alloy=False, alloy_config=False):
        if not self.inventory:
            raise Missing("Configure the existing Management VM Ansible inventory path.")
        alias = ANSIBLE_HOSTS[role]
        inv = shlex.quote(self.inventory)
        if alloy_config and role == "windows":
            module = "ansible.windows.win_shell"
            args = "(Get-FileHash -LiteralPath 'C:\\Program Files\\GrafanaLabs\\Alloy\\config.alloy' -Algorithm SHA256 -ErrorAction Stop).Hash"
        elif alloy_config:
            module, args = "ansible.builtin.command", "sha256sum /etc/alloy/config.alloy"
        elif alloy and role == "windows":
            module = "ansible.windows.win_shell"
            args = """$service = Get-Service -Name Alloy -ErrorAction Stop; [pscustomobject]@{Status=$service.Status.ToString(); Host=$env:COMPUTERNAME} | ConvertTo-Json -Compress"""
        elif alloy:
            module, args = "ansible.builtin.command", "systemctl is-active alloy"
        else:
            module = "ansible.windows.setup" if role == "windows" else "ansible.builtin.setup"
            args = "gather_subset=min" if role == "windows" else "gather_subset=min filter=ansible_hostname,ansible_system"
        base = f"ansible -i {inv} {alias}"
        hosts = self.execution(base + " --list-hosts")
        if [line.strip() for line in hosts.splitlines()[1:] if line.strip()] != [alias]:
            raise Missing(f"Inventory does not resolve uniquely to the expected {alias} guest.")
        become = " --become" if alloy_config and role == "linux" else ""
        data = self.execution(f"{base}{become} -m {module} -a {shlex.quote(args)} -o")
        # Keep only allowlisted facts or service status from the singleton result.
        match = re.search(rf"^{alias} \| (?:SUCCESS|CHANGED)(?: \| rc=0)? => (\{{.*\}})$", data, re.M)
        if not match:
            raise EvidenceError(f"Ansible did not return a successful result for {alias}.")
        result = json.loads(match[1])
        if alloy_config:
            output = result.get("stdout", "").split()
            if not output or not re.fullmatch(r"[a-fA-F0-9]{64}", output[0]):
                raise Missing(f"Alloy configuration digest was not available for {alias}.")
            return output[0].lower()
        if alloy and role == "windows":
            values = json.loads(result.get("stdout", "{}"))
            return {"status": values.get("Status"), "host": values.get("Host")}
        if alloy:
            return {"status": result.get("stdout", "")}
        facts = result.get("ansible_facts", {})
        return {"host": facts.get("ansible_hostname"), "system": facts.get("ansible_system") or facts.get("ansible_os_family")}


def wait_for(check, seconds, run):
    deadline = time.monotonic() + seconds
    while True:
        result = check()
        if result is not None:
            return result
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise Missing("Required fresh evidence did not arrive before the polling deadline.")
        run.log(f"Waiting for evidence | remaining={int(remaining)}s")
        time.sleep(min(5, remaining))


def execute(module, title, labels, files, collect, argv=None):
    parser = argparse.ArgumentParser(description=title)
    parser.add_argument("--config", type=Path, default=CONFIG)
    parser.add_argument("--inventory-only", action="store_true", help="Report local hypervisor inventory without AWS or guest connections.")
    args = parser.parse_args(argv)
    run = Run(ROOT, module, title, labels, files, scope="CS2 Sandbox and explicitly bound local guests.",
              method="Read-only AWS, guest, and service observations.")
    try:
        aws = None if args.inventory_only else authenticate()
        run.log(f"Innovatech Solutions / {title} | {run.run_id}")
        if aws:
            run.log(f"STS verified account {ACCOUNT}; region {REGION}.")
        run.context["git_commit"] = command("git", "-C", str(ROOT), "rev-parse", "HEAD")
        settings = load_settings(args.config)
        providers = inventory(settings)
        guests = {role: selected(settings, providers, role) for role in ("management", "windows", "linux")}
        run.save("vm-status.json", [{"providers": providers, "guests": guests}])
        for role, guest in guests.items():
            run.log(f"VM {role} | {guest['state']}")
        collect(run, settings, guests, aws)
    except KeyboardInterrupt:
        run.error = "Run interrupted; saved collected evidence."
    except Missing as exc:
        run.context["prerequisite"] = str(exc)
        run.log(f"NOT VERIFIED | {exc}", "NOT VERIFIED")
    except EvidenceError as exc:
        run.error = str(exc)
    except (OSError, ValueError, KeyError, TypeError, IndexError) as exc:
        run.error = f"Evidence response could not be processed ({type(exc).__name__})."
    return run.finish()
