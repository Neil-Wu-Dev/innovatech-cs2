"""Discover and manage explicitly selected, persistent CS2 guests."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import xml.etree.ElementTree as ET

from .auth import EvidenceError

ROOT = Path(__file__).resolve().parents[3]
CONFIG = ROOT / "tests/e2e/.local/settings.json"
VM_ROOT = ROOT.with_name(ROOT.name + "-vms")
ROLES = ("management", "client-1", "client-2")
UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", re.I)
ROLE_NAMES = {"management": {"management", "management-vm", "mgmt", "mgmt-vm"},
              "client-1": {"client-1", "client-1-vm"}, "client-2": {"client-2", "client-2-vm"}}


def command(*args, timeout=20, environment=None):
    try:
        result = subprocess.run(args, capture_output=True, timeout=timeout, check=False,
                                env={**{k: v for k, v in os.environ.items() if not k.upper().startswith("AWS_")},
                                     **(environment or {})})
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise EvidenceError(f"{Path(args[0]).name} could not run ({type(exc).__name__}).") from exc
    raw = result.stdout
    output = raw.decode("utf-16-le" if b"\x00" in raw[:64] else "utf-8-sig", errors="replace")
    if result.returncode:
        raise EvidenceError(f"{Path(args[0]).name} exited with code {result.returncode}.")
    return output.strip()


def executable(name, *relative_paths):
    found = shutil.which(name)
    if found:
        return found
    for folder in ("ProgramFiles", "ProgramFiles(x86)"):
        if os.getenv(folder):
            for relative in relative_paths:
                candidate = Path(os.environ[folder]) / relative
                if candidate.is_file():
                    return str(candidate)
    return None


def load_settings(path):
    if path == CONFIG and not path.is_file():
        return {}
    try:
        settings = json.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(settings, dict):
            raise ValueError
        return settings
    except (OSError, ValueError) as exc:
        raise EvidenceError("The local CS2 settings file is missing or invalid.") from exc


def vbox_environment(settings):
    home = settings.get("virtualbox", {}).get("user_home")
    if not home:
        return {}
    if not Path(home).is_absolute() or not Path(home).is_dir():
        raise EvidenceError("The configured VirtualBox registry directory does not exist.")
    return {"VBOX_USER_HOME": home}


def virtualbox(tool, settings):
    env = vbox_environment(settings)
    for line in command(tool, "list", "vms", environment=env).splitlines():
        match = re.fullmatch(r'"(.*)" \{([0-9a-fA-F-]+)\}', line)
        if not match or not UUID.fullmatch(match[2]):
            continue
        name, vm_id = match.groups()
        info = command(tool, "showvminfo", vm_id, "--machinereadable", environment=env)
        properties = dict(re.findall(r'^(VMState|CfgFile)="(.*)"\r?$', info, re.M))
        path = properties.get("CfgFile")
        yield {"id": vm_id, "name": name, "state": properties.get("VMState", "unknown"),
               "path": path.replace("\\\\", "\\") if path and os.name == "nt" else path}


def register_bound_virtualbox(settings, config, provider):
    """Restore only the manifest's existing guests in the dedicated registry."""
    home = settings.get("virtualbox", {}).get("user_home")
    bindings = settings.get("vms", {})
    if not home or not all(bindings.get(role, {}).get("provider") == "virtualbox" for role in ROLES):
        return []
    root = config.resolve().parent
    registry = Path(home)
    if registry.resolve() != root / "virtualbox" or registry.is_symlink():
        raise EvidenceError("Expected the dedicated CS2 VirtualBox registry beside the settings file.")
    if provider.get("error") or not provider.get("tool"):
        raise EvidenceError(provider.get("error") or "VirtualBox is unavailable for the bound CS2 guests.")
    manifest_path = root / "manifest.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
        declared = manifest["vms"]
        if manifest["project"] != "innovatech-cs2-script2" or set(declared) != set(ROLES):
            raise ValueError
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise EvidenceError(f"Cannot verify the CS2 VM manifest at {manifest_path}.") from exc

    registry_file = registry / "VirtualBox.xml"

    def registrations():
        if registry_file.is_symlink():
            raise EvidenceError(f"The dedicated VirtualBox registry file is redirected: {registry_file}.")
        if not registry_file.exists():
            return {}
        try:
            entries = ET.parse(registry_file).findall("./{*}Global/{*}MachineRegistry/{*}MachineEntry")
            return {entry.attrib["uuid"].strip("{}").lower(): (registry / entry.attrib["src"]).resolve()
                    for entry in entries}
        except (OSError, KeyError, ET.ParseError) as exc:
            raise EvidenceError(f"Cannot read the dedicated VirtualBox registry: {registry_file}.") from exc

    registered = registrations()
    observed = {guest["id"].lower(): guest for guest in provider["vms"]}
    if set(registered) != set(observed):
        raise EvidenceError("VBoxManage inventory differs from the dedicated CS2 registry. Close other VirtualBox sessions and retry.")
    pending = []
    used_ids = set()
    for role in ROLES:
        name = f"cs2-{role}"
        vm_id = str(bindings[role].get("id", "")).lower()
        directory = root / "machines" / name
        path, disk = directory / f"{name}.vbox", directory / f"{name}.vdi"
        entry = declared[role]
        if (not UUID.fullmatch(vm_id) or vm_id in used_ids or str(entry.get("uuid", "")).lower() != vm_id
                or entry.get("name") != name or Path(entry.get("disk", "")) != disk):
            raise EvidenceError(f"The manifest and settings disagree on the {role} VM binding.")
        used_ids.add(vm_id)
        if any(not item.is_file() or item.resolve() != item for item in (path, disk)):
            raise EvidenceError(f"Missing or redirected CS2 VM files for {role}: {path}, {disk}.")
        try:
            machine = ET.parse(path).find("./{*}Machine")
        except (OSError, ET.ParseError) as exc:
            raise EvidenceError(f"Cannot read the VirtualBox definition for {role}: {path}.") from exc
        if (machine is None or machine.get("uuid", "").strip("{}").lower() != vm_id
                or machine.get("name") != name):
            raise EvidenceError(f"The VirtualBox definition does not match the manifest for {role}: {path}.")
        if vm_id in observed:
            guest = observed[vm_id]
            if guest["name"] != name or not guest.get("path") or Path(guest["path"]).resolve() != path or registered[vm_id] != path:
                raise EvidenceError(f"The registered {role} VM points to a different definition.")
        elif any(guest["name"].casefold() == name.casefold() for guest in observed.values()):
            raise EvidenceError(f"A different VM already uses the name {name}.")
        else:
            pending.append((role, vm_id, path))

    restored = []
    for role, vm_id, path in pending:
        try:
            command(provider["tool"], "registervm", str(path), environment=vbox_environment(settings))
        except EvidenceError as exc:
            raise EvidenceError(f"Could not register {role} in {registry}: {exc}") from exc
        if registrations().get(vm_id) != path:
            raise EvidenceError(f"VirtualBox did not record {role} in the dedicated registry: {registry_file}.")
        restored.append(role)
    return restored


def vmware(tool, settings):
    running = command(tool, "-T", "ws", "list").splitlines()[1:]
    live = {os.path.normcase(os.path.normpath(item)): item for item in running if item.lower().endswith(".vmx")}
    registered = dict(live)
    appdata = os.getenv("APPDATA")
    inventory = Path(appdata) / "VMware/inventory.vmls" if appdata else None
    if inventory and inventory.is_file():
        for item in re.findall(r'\.config\s*=\s*"([^"]+\.vmx)"', inventory.read_text(encoding="utf-8-sig", errors="replace"), re.I):
            registered[os.path.normcase(os.path.normpath(item))] = item
    for entry in settings.get("vms", {}).values():
        if entry.get("provider") == "vmware" and entry.get("id"):
            path = Path(entry["id"])
            if path.is_absolute() and path.suffix.lower() == ".vmx" and path.is_file():
                registered[os.path.normcase(os.path.normpath(path))] = str(path)
    for key, path in registered.items():
        yield {"id": path, "name": Path(path).stem, "state": "running" if key in live else "not-running", "path": path}


def inventory(settings):
    configured_vbox = settings.get("virtualbox", {}).get("executable")
    vbox = (configured_vbox if configured_vbox else executable("VBoxManage", "Oracle/VirtualBox/VBoxManage.exe"))
    workstation = executable("vmrun", "VMware/VMware Workstation/vmrun.exe")
    ps = executable("powershell.exe") if os.name == "nt" else None
    providers = {
        "virtualbox": {"tool": vbox, "vms": []},
        "vmware": {"tool": workstation, "vms": []},
        "hyperv": {"tool": None, "vms": []},
    }
    if os.name == "nt" and (wsl := executable("wsl.exe")):
        providers["wsl"] = {"tool": wsl, "vms": [], "lifecycle": "unsupported as a CS2 guest provider"}
        try:
            rows = command(wsl, "--list", "--verbose").splitlines()[1:]
            providers["wsl"]["distributions"] = [
                {"name": parts[0].removeprefix("*").strip(), "state": parts[1], "version": parts[2]}
                for row in rows if len(parts := re.split(r"\s{2,}", row.strip())) == 3
            ]
        except EvidenceError as exc:
            providers["wsl"]["error"] = str(exc)
    if ps:
        try:
            response = command(ps, "-NoProfile", "-NonInteractive", "-Command",
                               "$ErrorActionPreference='Stop'; if (Get-Module -ListAvailable Hyper-V) { "
                               "'installed'; ConvertTo-Json -Compress -InputObject @(Get-VM | "
                               "Select-Object @{n='id';e={[string]$_.Id}},@{n='name';e={$_.Name}},"
                               "@{n='state';e={[string]$_.State}},@{n='path';e={$_.Path}}) }")
            if response.startswith("installed"):
                providers["hyperv"]["tool"] = ps
                providers["hyperv"]["vms"] = json.loads(response.partition("\n")[2])
        except (EvidenceError, ValueError):
            providers["hyperv"]["error"] = "Hyper-V availability or inventory could not be verified."
    for provider, loader in (("virtualbox", lambda: virtualbox(vbox, settings)), ("vmware", lambda: vmware(workstation, settings))):
        if providers[provider]["tool"]:
            try:
                providers[provider]["vms"] = list(loader())
            except (EvidenceError, OSError) as exc:
                providers[provider]["error"] = str(exc)
    return providers


def selected(settings, providers, role):
    bindings = settings.get("vms", {})
    binding = bindings.get(role, {})
    provider = providers.get(binding.get("provider"), {})
    vm_id = binding.get("id")
    if not vm_id:
        names = ROLE_NAMES[role]
        candidates = [{**vm, "provider": name} for name, item in providers.items() for vm in item["vms"]
                      if (label := re.sub(r"[ _]+", "-", vm["name"].lower())) in names
                      or label.removeprefix("innovatech-cs2-").removeprefix("cs2-") in names]
        return {"role": role, "state": "unbound", "candidates": candidates}
    if not provider or binding.get("provider") == "wsl":
        return {"role": role, "state": "unavailable"}
    if any(other_role != role and other.get("provider") == binding["provider"] and
           os.path.normcase(other.get("id") or "") == os.path.normcase(vm_id)
           for other_role, other in bindings.items()):
        return {"role": role, "state": "ambiguous"}
    matches = [vm for vm in provider["vms"] if os.path.normcase(vm["id"]) == os.path.normcase(vm_id)]
    if len(matches) == 1:
        return {**matches[0], "role": role, "provider": binding["provider"]}
    return {"role": role, "state": "unavailable" if provider.get("error") or not provider.get("tool") else "missing"}


def auto_bind(settings, providers, path):
    """Persist unique, explicitly CS2-named guests and leave existing bindings alone."""
    bindings = dict(settings.get("vms", {}))
    changed = False
    for role in ROLES:
        if bindings.get(role, {}).get("id"):
            continue
        candidates = [
            item for item in selected(settings, providers, role).get("candidates", [])
            if re.sub(r"[ _]+", "-", item["name"].lower()).startswith(("cs2-", "innovatech-cs2-"))
        ]
        if len(candidates) != 1:
            continue
        candidate = candidates[0]
        proposed = {**bindings, role: {"provider": candidate["provider"], "id": candidate["id"]}}
        if "provider" in selected({"vms": proposed}, providers, role):
            bindings = proposed
            changed = True
    if not changed:
        return settings

    updated = {**settings, "vms": bindings}
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as handle:
        temporary = handle.name
        json.dump(updated, handle, indent=2)
        handle.write("\n")
    try:
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)
    return updated


def create_guest(settings, path, role, ova, expected_hash, confirm=False):
    """Import one approved single-guest VirtualBox appliance into the CS2 VM directory."""
    if not confirm:
        raise EvidenceError("Creating a VM requires explicit --execute.")
    providers = inventory(settings)
    existing = selected(settings, providers, role)
    if "provider" in existing or existing.get("candidates") or existing["state"] != "unbound":
        raise EvidenceError(f"{role} already has a binding or candidate; reuse it instead of creating a duplicate.")
    provider = providers["virtualbox"]
    if not provider.get("tool") or provider.get("error"):
        raise EvidenceError("A working VirtualBox installation is required to import a CS2 OVA.")
    if not ova or ova.suffix.lower() != ".ova" or not ova.is_file() or not re.fullmatch(r"[a-fA-F0-9]{64}", expected_hash or ""):
        raise EvidenceError("Specify an approved bootable CS2 OVA and its trusted SHA-256.")
    with ova.open("rb") as media:
        digest = hashlib.sha256()
        for chunk in iter(lambda: media.read(1024 * 1024), b""):
            digest.update(chunk)
    if digest.hexdigest() != expected_hash.lower():
        raise EvidenceError("The CS2 OVA SHA-256 differs from the approved digest.")
    try:
        with tarfile.open(ova, "r:") as archive:
            descriptors = [entry for entry in archive if entry.isfile() and entry.name.lower().endswith(".ovf")]
            if len(descriptors) != 1 or descriptors[0].size > 1024 * 1024:
                raise EvidenceError("The appliance must contain exactly one bounded OVF descriptor.")
            with archive.extractfile(descriptors[0]) as descriptor:
                root = ET.fromstring(descriptor.read())
    except (OSError, tarfile.TarError, ET.ParseError) as exc:
        raise EvidenceError("The appliance OVF descriptor could not be verified.") from exc
    systems = [element for element in root.iter() if element.tag.rsplit("}", 1)[-1] == "VirtualSystem"]
    if len(systems) != 1:
        raise EvidenceError("The appliance must contain exactly one virtual system.")
    name = f"cs2-{role}"
    if VM_ROOT.is_symlink() or VM_ROOT.resolve() != VM_ROOT or (VM_ROOT / name).exists():
        raise EvidenceError("The CS2 VM storage location is redirected or already in use.")
    import_args = (provider["tool"], "import", str(ova.resolve()), "--vsys=0", f"--vmname={name}",
                   f"--basefolder={VM_ROOT}")
    env = vbox_environment(settings)
    command(*import_args, "--dry-run", timeout=60, environment=env)
    VM_ROOT.mkdir(parents=True, exist_ok=True)
    command(*import_args, timeout=1800, environment=env)
    observed = inventory(settings)
    candidates = selected(settings, observed, role).get("candidates", [])
    matches = [item for item in candidates if item["name"] == name and item["provider"] == "virtualbox"
               and item.get("path") and Path(item["path"]).resolve().is_relative_to(VM_ROOT / name)]
    if len(matches) != 1:
        raise EvidenceError("The imported VM could not be verified under the expected CS2 storage path.")
    updated = auto_bind(settings, observed, path)
    created = selected(updated, observed, role)
    if created.get("id") != matches[0]["id"]:
        raise EvidenceError("The imported CS2 guest could not be uniquely bound.")
    return created


def change(settings, role, action, confirm=False):
    if action not in {"start", "shutdown"} or not confirm:
        raise EvidenceError("Lifecycle operations require explicit --execute.")
    providers = inventory(settings)
    vm = selected(settings, providers, role)
    if "provider" not in vm:
        raise EvidenceError("The requested CS2 guest has no unique verified binding.")
    state = vm["state"].lower()
    if action == "start" and state == "running":
        return "Already running"
    if action == "shutdown" and state in {"off", "poweroff", "poweredoff", "not-running"}:
        return "Already not running"
    if ((action == "start" and state not in {"off", "poweroff", "poweredoff", "not-running"})
            or (action == "shutdown" and state != "running")):
        raise EvidenceError("Guest is in a transitional or unsupported state.")
    tool = providers[vm["provider"]]["tool"]
    vm_id = vm["id"]
    if vm["provider"] == "virtualbox":
        args = ("startvm", vm_id, "--type", "headless") if action == "start" else ("controlvm", vm_id, "acpipowerbutton")
        command(tool, *args, environment=vbox_environment(settings))
    elif vm["provider"] == "vmware":
        command(tool, "-T", "ws", "start", vm_id, "nogui") if action == "start" else command(tool, "-T", "ws", "stop", vm_id, "soft")
    else:
        if not UUID.fullmatch(vm_id):
            raise EvidenceError("Invalid Hyper-V guest ID.")
        verb = "Start-VM" if action == "start" else "Stop-VM"
        command(tool, "-NoProfile", "-NonInteractive", "-Command",
                f"$ErrorActionPreference='Stop'; Get-VM -Id '{vm_id}' | {verb}")
    return "Action requested. Check status and guest readiness separately."


def wait_power_state(settings, role, timeout, *, running, log=print):
    states = {"running"} if running else {"off", "poweroff", "poweredoff", "not-running"}
    expected = "running" if running else "powered off"
    deadline = time.monotonic() + timeout
    while True:
        vm = selected(settings, inventory(settings), role)
        if vm["state"].lower() in states:
            return vm
        if vm["state"] in {"missing", "unbound", "unavailable", "ambiguous"} or time.monotonic() >= deadline:
            raise EvidenceError(f"{role}: {vm['state']}; {expected} state was not verified.")
        log(f"Waiting for {role} | state={vm['state']} | remaining={max(0, int(deadline - time.monotonic()))}s")
        time.sleep(3)


def wait_running(settings, role, timeout, log=print):
    return wait_power_state(settings, role, timeout, running=True, log=log)



def bootstrap_identity(settings, role):
    from .validation import ssh_arguments

    cfg = settings["management"]
    binding = settings["vms"][role]
    port = binding.get("ssh_port", cfg.get("ssh_port"))
    expected = binding.get("hostname") or f"cs2-{role}"

    if cfg["ssh_target"] != "cs2admin@127.0.0.1":
        raise EvidenceError("Unexpected local SSH target.")

    args = ssh_arguments(cfg, port)

    try:
        result = subprocess.run(
            [*args, "hostname; sha256sum /etc/machine-id"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15
        )
    except subprocess.TimeoutExpired as exc:
        raise EvidenceError(f"{role}: SSH connection timed out.") from exc

    if result.returncode:
        reason = result.stderr.strip().replace("\n", " ")[:350]
        raise EvidenceError(
            f"{role}: SSH exit {result.returncode}: {reason}"
        )

    lines = result.stdout.strip().splitlines()

    if len(lines) != 2 or lines[0].strip() != expected:
        raise EvidenceError(f"{role}: guest hostname mismatch.")

    if role == "management":
        if lines[1].split()[0] != cfg["machine_id_sha256"]:
            raise EvidenceError("Management machine identity mismatch.")

    return args


def shutdown_bound_guest(settings, role, log=print):
    off = {"off", "poweroff", "poweredoff", "not-running"}

    state = selected(settings, inventory(settings), role)["state"].lower()

    if state in off:
        return

    if state != "running":
        raise EvidenceError(f"{role}: unexpected shutdown state {state}.")

    # Prefer an authenticated operating-system shutdown.
    try:
        args = bootstrap_identity(settings, role)
        command(
            *args,
            "sudo -n systemctl stop wg-quick@wg0 2>/dev/null || true; "
            "sudo -n systemctl poweroff --no-block",
            timeout=25
        )
        log(f"{role}: Linux shutdown requested.")
        wait_power_state(settings, role, 30, running=False, log=log)
        return
    except EvidenceError as exc:
        log(f"{role}: graceful SSH shutdown unavailable: {exc}")

    # The guest may already be shutting down.
    state = selected(settings, inventory(settings), role)["state"].lower()

    if state in off:
        return

    log(f"{role}: requesting ACPI shutdown.")
    change(settings, role, "shutdown", confirm=True)
    wait_power_state(settings, role, 60, running=False, log=log)


def wait_ready(settings, role, timeout=60, services=False):
    from .validation import Management, SERVICES

    deadline = time.monotonic() + timeout
    wait_running(settings, role, timeout)
    if role != "management":
        wait_running(settings, "management", max(0, deadline - time.monotonic()))
    while True:
        try:
            if role == "management" and not services:
                args = bootstrap_identity(settings, role)
                command(*args, "mountpoint -q /boot && mountpoint -q /boot/efi && "
                        "systemctl is-system-running --quiet", timeout=15)
                return {
                    "role": role,
                    "guest_ready": True,
                    "management_identity_verified": True
                }
            mgmt = Management(settings)
            if services:
                ready = []
                for service, endpoints in SERVICES.items():
                    for port, path in endpoints.items():
                        mgmt.http(service, port, path, decode=False)
                        ready.append({"role": service, "port": port, "path": path})
                return {"role": role, "services": ready}
            if role == "management":
                return {"role": role, "guest_ready": True, "management_identity_verified": True}
            result = mgmt.guest(role)
            if result.get("host") and result.get("system"):
                return {"role": role, "guest_ready": True, **result}
        except EvidenceError as exc:
            print(f"{role}: readiness pending | {exc}", flush=True)
            reason = str(exc).lower()
            if any(item in reason for item in (
                "host key verification failed",
                "remote host identification has changed",
                "identity mismatch",
                "hostname mismatch",
                "permission denied"
            )):
                raise
            if time.monotonic() >= deadline:
                raise EvidenceError(
                    f"{role}: guest readiness failed: {exc}"
                ) from exc
        if time.monotonic() >= deadline:
            raise EvidenceError(f"{role}: guest readiness timed out.")
        print(f"Waiting for {role} guest readiness.")
        time.sleep(3)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("status", "bind", "plan-create", "create", "start", "shutdown", "wait-running", "wait-ready", "wait-services"),
                        nargs="?", default="status")
    parser.add_argument("role", choices=ROLES, nargs="?")
    parser.add_argument("--config", type=Path, default=CONFIG)
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--ova", type=Path)
    parser.add_argument("--sha256")
    args = parser.parse_args()
    try:
        settings = load_settings(args.config)
        if args.action in {"create", "start", "shutdown", "wait-running", "wait-ready", "wait-services"}:
            if not args.role:
                raise EvidenceError("Select exactly one CS2 guest role.")
            if args.action == "create":
                print(json.dumps(create_guest(settings, args.config, args.role, args.ova, args.sha256, args.execute),
                                 indent=2))
            elif args.action == "wait-running":
                print(json.dumps(wait_running(settings, args.role, 60), indent=2))
            elif args.action == "wait-ready":
                print(json.dumps(wait_ready(settings, args.role), indent=2))
            elif args.action == "wait-services":
                if args.role != "management":
                    raise EvidenceError("Private services must be checked from the bound Management VM.")
                print(json.dumps(wait_ready(settings, args.role, services=True), indent=2))
            else:
                print(change(settings, args.role, args.action, args.execute))
        else:
            providers = inventory(settings)
            if args.action == "bind":
                if not args.execute:
                    raise EvidenceError("Persisting verified bindings requires explicit --execute.")
                settings = auto_bind(settings, providers, args.config)
            guests = [selected(settings, providers, role) for role in ROLES]
            result = {"providers": providers, "guests": guests, "external_vm_root": str(VM_ROOT)}
            if args.action == "plan-create":
                result["creation_plan"] = [
                    {"role": guest["role"], "destination": guest.get("path") if "provider" in guest else str(VM_ROOT / guest["role"]),
                     "disposition": ("reuse" if "provider" in guest else "review existing candidates" if guest.get("candidates")
                                     else "review inventory first"),
                     "requires": ["verified hypervisor", "approved OS installation media and license",
                                  "existing CS2 network plan", "pinned guest identity and remote access"]}
                    for guest in guests
                ]
            print(json.dumps(result, indent=2))
    except EvidenceError as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
