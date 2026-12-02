"""Shared execution, AWS discovery and pinned Management VM diagnostics."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import time
import urllib.parse
import subprocess
import sys

from .auth import ACCOUNT, PREFIX, REGION, EvidenceError, authenticate
from .report import Run
from .vm import CONFIG, ROOT, ROLES, change, command, inventory, load_settings, selected, wait_power_state, wait_ready

HOSTS = {"gateway": "10.72.0.10", "monitoring": "10.72.10.10", "soar": "10.72.20.10"}
SERVICES = {"monitoring": {3000: "/api/health", 3100: "/ready", 9090: "/-/ready"},
            "soar": {3001: "/api/v1/checkusers"}}
CLIENT_IPS = {"client-1": "10.73.0.2", "client-2": "10.73.0.3"}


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
        port = cfg.get("ssh_port", 22)
        if type(port) is not int or not 1 <= port <= 65535:
            raise Missing("Configure a valid Management VM SSH port.")
        self.args = ssh_arguments(cfg, port)
        self.fingerprint = fingerprint
        self.inventory = cfg.get("ansible_inventory", "")
        self.api_headers = {3000: cfg.get("grafana_headers_file") or "/home/cs2admin/.config/innovatech-cs2/grafana.headers",
                            3001: cfg.get("shuffle_headers_file") or "/home/cs2admin/.config/innovatech-cs2/shuffle.headers"}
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

    def http(self, role, port, path, query=None, *, decode=True, authenticated=False):
        if role not in SERVICES or port not in SERVICES[role]:
            raise Mismatch("Service is outside the CS2 test scope.")
        address = HOSTS[role]
        if self.route(address).get("dev") != "wg0":
            raise Mismatch(f"{role} does not route through the Management VM's WireGuard interface.")
        suffix = "?" + urllib.parse.urlencode(query) if query else ""
        url = shlex.quote(f"http://{address}:{port}{path}{suffix}")
        header = ""
        check = ""
        if authenticated:
            path = self.api_headers.get(port)
            if not isinstance(path, str) or not path.startswith("/home/") or any(char in path for char in "\r\n"):
                raise Missing(f"Configure a protected API header file on Management for {role} port {port}.")
            quoted = shlex.quote(path)
            check = (
                f"test -f {quoted} && test ! -L {quoted} && "
                f"""test "$(stat -c '%a:%u' -- {quoted})" = "600:$(id -u)" && """
            )
            header = " --header " + shlex.quote("@" + path)
        data, _, status = self.execution(
            f"{check}curl --noproxy '*' --proto '=http' -fsS --max-time 8 --max-filesize 1048576"
            f"{header} -w '\\n%{{http_code}}' {url}"
        ).rpartition("\n")
        if not re.fullmatch(r"2[0-9]{2}", status):
            raise Mismatch(f"{role} service did not return HTTP 2xx.")
        return json.loads(data) if decode else data

    def _client(self, role, module, args, *, become=False):
        if not self.inventory:
            raise Missing("Configure the existing Management VM Ansible inventory path.")
        if role not in CLIENT_IPS:
            raise Mismatch("The requested guest is outside the CS2 client inventory.")
        alias = role
        inv = shlex.quote(self.inventory)
        venv = '$HOME/.local/share/innovatech-cs2/venv/bin'
        base = f'PATH="{venv}:$PATH" ansible -i {inv} {alias}'
        hosts = self.execution(base + " --list-hosts")
        if [line.strip() for line in hosts.splitlines()[1:] if line.strip()] != [alias]:
            raise Missing(f"Inventory does not resolve uniquely to the expected {alias} guest.")
        binding = json.loads(self.execution(f'PATH="{venv}:$PATH" ansible-inventory -i {inv} --host {alias}'))
        if binding.get("ansible_host") != CLIENT_IPS[role] or binding.get("ansible_connection", "ssh") != "ssh":
            raise Mismatch(f"Inventory connection for {alias} does not match the CS2 WireGuard SSH endpoint.")
        escalation = " --become" if become else ""
        # Obtain structured per-host results instead of parsing CLI output.
        script = (
            'umask 077; '
            'result_dir=$(mktemp -d) || exit 1; '
            'trap \'rm -rf -- "$result_dir"\' EXIT; '
            f'{base}{escalation} -m {shlex.quote(module)} '
            f'-a {shlex.quote(args)} '
            '--tree "$result_dir" >/dev/null && '
            f'cat -- "$result_dir"/{shlex.quote(alias)}'
        )

        data = self.execution(script)

        try:
            result = json.loads(data)
        except (ValueError, TypeError) as exc:
            raise EvidenceError(
                f"Invalid Ansible JSON result for {alias}."
            ) from exc

        if (
            not isinstance(result, dict)
            or not result
            or result.get("failed")
            or result.get("unreachable")
            or result.get("skipped")
        ):
            raise EvidenceError(
                f"Ansible execution failed for {alias}."
            )

        if module in ("command", "ansible.builtin.command"):
            if result.get("rc") != 0:
                raise EvidenceError(
                    f"Ansible command failed for {alias}."
                )
            if not isinstance(result.get("stdout"), str):
                raise EvidenceError(
                    f"Missing Ansible command output for {alias}."
                )

        return result

    def guest(self, role, *, alloy=False, alloy_config=False):
        if alloy_config:
            result = self._client(role, "ansible.builtin.command", "sha256sum /etc/alloy/config.alloy", become=True)
            output = result.get("stdout", "").split()
            if not output or not re.fullmatch(r"[a-fA-F0-9]{64}", output[0]):
                raise Missing(f"Alloy configuration digest was not available for {role}.")
            return output[0].lower()
        if alloy:
            result = self._client(role, "ansible.builtin.command", "systemctl is-active alloy")
            return {"status": result.get("stdout", "")}
        result = self._client(role, "ansible.builtin.setup",
                              "gather_subset=min filter=ansible_hostname,ansible_system,ansible_distribution,ansible_distribution_version")
        facts = result.get("ansible_facts", {})
        return {"host": facts.get("ansible_hostname"), "system": facts.get("ansible_system"),
                "distribution": facts.get("ansible_distribution"), "version": facts.get("ansible_distribution_version")}

    def validation_log(self, role, marker, sequence, *, alert=False):
        if not re.fullmatch(r"cs2-validation-[0-9a-f]{32}", marker) or not 1 <= sequence <= 5:
            raise Mismatch("Invalid controlled monitoring event.")
        message = f"{marker} #{sequence} " + ("Failed password for cs2-validation" if alert else "journal ingestion")
        self._client(role, "ansible.builtin.command",
                     json.dumps({"argv": ["logger", "-p", "authpriv.info", "-t", "sshd", "--", message]}))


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


def ssh_arguments(cfg, port):
    args = ["ssh", "-F", "none", "-p", str(port), "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
            "-o", "StrictHostKeyChecking=yes", "-o", f'UserKnownHostsFile="{cfg["known_hosts_file"]}"',
            "-o", "GlobalKnownHostsFile=none", "-T"]
    if cfg.get("identity_file"):
        args += ["-i", cfg["identity_file"], "-o", "IdentitiesOnly=yes"]
    return args + ["--", cfg["ssh_target"]]


def lock_guests(settings, config):
    registry = settings.get("virtualbox", {}).get("user_home")
    path = (Path(registry) if registry else config.parent) / "cs2-e2e.lock"
    lock = None
    try:
        lock = path.open("a+b")
        if os.name == "nt":
            import msvcrt
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return lock
    except OSError as exc:
        if lock:
            lock.close()
        raise EvidenceError("The CS2 VM lifecycle is in use or its registry lock is unavailable.") from exc


from .vm import shutdown_bound_guest, bootstrap_identity

def start_bound_guests(settings, guests, run, gateway_ip=None):
    unavailable = [role for role in ROLES if "provider" not in guests[role]]
    if unavailable:
        raise Missing("VM startup requires verified bindings for: " + ", ".join(unavailable) + ".")
    management = settings.get("management", {})
    if not all(management.get(key) for key in ("ssh_target", "known_hosts_file", "machine_id_sha256", "ansible_inventory")):
        raise Missing("VM startup requires a pinned Management SSH identity and Ansible inventory.")
    guest_settings = settings["vms"]
    ports = {role: guest_settings[role].get("ssh_port", management.get("ssh_port") if role == "management" else None)
             for role in ROLES}
    if (not management["ssh_target"].endswith("@127.0.0.1") or
            any(type(port) is not int or not 1 <= port <= 65535 for port in ports.values()) or len(set(ports.values())) != 3):
        raise Missing("Configure a distinct pinned loopback SSH port for each local guest.")
    for role in ROLES:
        run.log(f"VM {role} | {change(settings, role, 'start', confirm=True)}")
    wait_ready(settings, "management", timeout=120)
    vpn_commands = {}
    missing_configs = []
    for role, port in ports.items():
        expected = shlex.quote(guest_settings[role].get("hostname") or f"cs2-{role}")
        args = ssh_arguments(management, port)
        check = f'test "$(hostname)" = {expected}'
        def ready():
            try:
                bootstrap_identity(settings, role)
                return True
            except EvidenceError as exc:
                run.log(f"{role}: SSH readiness | {exc}")
                return None
        try:
            wait_for(ready, 55, run)
        except Missing as exc:
            raise Missing(f"{role}: pinned bootstrap SSH was unavailable.") from exc
        try:
            command(*args, "sudo -n test -s /etc/wireguard/wg0.conf", timeout=12)
        except EvidenceError:
            missing_configs.append(role)
        vpn_commands[role] = args
    if "management" in missing_configs:
        raise Missing("Run the existing deployment workflow in network mode before the first local test.")
    # Reconcile both client peers from the already provisioned pinned Management config.
    mgmt = Management(settings)
    peer = mgmt.execution("sudo -n awk '$1 == \"PublicKey\" && $2 == \"=\" {print $3}' /etc/wireguard/wg0.conf").strip()
    endpoint = mgmt.execution("sudo -n awk '$1 == \"Endpoint\" && $2 == \"=\" {print $3}' /etc/wireguard/wg0.conf").strip()
    if gateway_ip and endpoint != f"{gateway_ip}:51820":
        raise Missing("Management VPN endpoint does not match the live CS2 AWS Gateway.")
    if not re.fullmatch(r"[A-Za-z0-9+/]{43}=", peer) or not re.fullmatch(r"[0-9.]+:51820", endpoint):
        raise Missing("The pinned Management VPN lacks a valid provisioned Gateway peer.")
    try:
        subprocess.run([sys.executable, "-B", str(ROOT / "tests/e2e/network/configure-vpn.py"),
                        "--resource-root", str(Path(management["known_hosts_file"]).parent.parent),
                        "--gateway-ip", endpoint.split(":")[0], "--gateway-public-key", peer, "--clients-only"],
                       check=True, timeout=120)
    except (OSError, subprocess.SubprocessError) as exc:
        raise EvidenceError("Local peer provisioning failed; original guest keys retained.") from exc
    for role, args in vpn_commands.items():
        command(*args, "sudo -n systemctl start wg-quick@wg0", timeout=20)
        run.log(f"VM {role} | local WireGuard started")
    for role in ROLES:
        run.log(f"VM {role} | waiting for guest readiness")
        wait_ready(settings, role, timeout=120)
    run.log("Management VM | waiting for private services through WireGuard")
    wait_ready(settings, "management", timeout=90, services=True)


def deploy_local_telemetry(settings, run):
    import io
    import tarfile
    # Send only the local telemetry role, template, and dependency manifests.
    # No credentials or untracked secrets are packaged.
    names = ("ansible/ansible.cfg", "ansible/playbooks/bootstrap.yml", "ansible/roles/linux_alloy",
             "monitoring/alloy/linux/config.alloy.j2")
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name in names:
            path = ROOT / name
            if path.is_symlink() or any(p.is_symlink() for p in path.rglob("*")):
                raise EvidenceError("Refusing redirected telemetry sources.")
            archive.add(path, arcname=name)
    mgmt = Management(settings)
    inv = shlex.quote(mgmt.inventory)
    shell = ("set -eu; umask 077; stage=$(mktemp -d /tmp/cs2-telemetry.XXXXXXXXXX); "
             "trap 'rm -rf -- \"$stage\"' EXIT; tar -xzf - -C \"$stage\"; "
             "cd \"$stage\"; export ANSIBLE_CONFIG=\"$stage/ansible/ansible.cfg\"; "
             "v=$HOME/.local/share/innovatech-cs2/venv/bin; "
             f'"$v/ansible-playbook" -i {inv} ansible/playbooks/bootstrap.yml --limit client-1,client-2 '
             '-e cs2_monitoring_target=10.72.10.10 -e cs2_alloy_autostart=false')
    try:
        subprocess.run([*mgmt.args, "bash -c " + shlex.quote(shell)], input=buffer.getvalue(),
                       check=True, timeout=900)
    except (OSError, subprocess.SubprocessError) as exc:
        raise EvidenceError("Local telemetry rollout did not complete.") from exc
    run.log("Both local clients reconciled with the checked-in Alloy role.")


def execute(module, title, labels, files, collect, argv=None, *, manage_vms=False):
    parser = argparse.ArgumentParser(description=title)
    parser.add_argument("--config", type=Path, default=CONFIG)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--inventory-only", action="store_true", help="Report local hypervisor inventory without AWS or guest connections.")
    if manage_vms:
        modes.add_argument("--start-vms", action="store_true",
                           help="Start the three bound guests and shut them down after the run. This is the default.")
    if module == "monitoring-soar-e2e":
        parser.add_argument("--controlled-alert", action="store_true", help="Authorize the run-correlated controlled alert and incident recording.")
        parser.add_argument("--observe-dashboard", action="store_true",
                           help="Open the live Grafana dashboard and record operator-observed rendering.")
    args = parser.parse_args(argv)
    run = Run(ROOT, module, title, labels, files, scope="CS2 Sandbox and explicitly bound local guests.",
              method="Read-only AWS, guest, and service observations with managed local guest lifecycle.")
    shutdown = ()
    guest_lock = None
    try:
        run.log(f"Innovatech Solutions / {title} | {run.run_id}")
        settings = load_settings(args.config)
        if getattr(args, "controlled_alert", False):
            settings.setdefault("management", {})["controlled_alert"] = True
        if getattr(args, "observe_dashboard", False):
            settings.setdefault("management", {})["observe_dashboard"] = True
        providers = inventory(settings)
        guests = {role: selected(settings, providers, role) for role in ROLES}
        run.save("vm-status.json", [{"providers": providers, "guests": guests}])
        for role, guest in guests.items():
            run.log(f"VM {role} | {guest['state']}")
        if manage_vms and not args.inventory_only and any("provider" in guest for guest in guests.values()):
            guest_lock = lock_guests(settings, args.config)
            shutdown = tuple(role for role in reversed(ROLES)
                             if "provider" in guests[role])
        aws = None if args.inventory_only else authenticate()
        if aws:
            run.log(f"STS verified account {ACCOUNT}; region {REGION}.")
        if shutdown:
            try:
                start_bound_guests(settings, guests, run, gateway_ip=aws_hosts(aws)["gateway"]["PublicIpAddress"])
            except EvidenceError as exc:
                run.context["vm_startup"] = str(exc)
                run.log(f"VM startup incomplete | {exc}", "NOT VERIFIED")
            providers = inventory(settings)
            guests = {role: selected(settings, providers, role) for role in ROLES}
            run.save("vm-status.json", [*run.evidence["vm-status.json"]["records"],
                                       {"phase": "after startup", "providers": providers, "guests": guests}])
        if module == "monitoring-soar-e2e" and aws and shutdown and not run.context.get("vm_startup"):
            deploy_local_telemetry(settings, run)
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
    finally:
        errors = []
        for role in shutdown:
            try:
                shutdown_bound_guest(settings, role, log=run.log)
                run.log(f"VM {role} | powered off")
            except Exception as exc:
                errors.append(f"{role}: {exc}")
        if errors:
            run.error = " ".join(filter(None, (run.error, "Guest cleanup incomplete. " + " ".join(errors))))
        if guest_lock:
            guest_lock.close()
    return run.finish()
