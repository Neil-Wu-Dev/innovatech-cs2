"""Discover and manage explicitly selected, persistent CS2 guests."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time

from .auth import EvidenceError

ROOT = Path(__file__).resolve().parents[3]
CONFIG = ROOT / "tests/e2e/.local/settings.json"
VM_ROOT = ROOT.with_name(ROOT.name + "-vms")
ROLES = ("management", "windows", "linux")
UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", re.I)
ROLE_NAMES = {"management": {"management", "management-vm", "mgmt", "mgmt-vm"},
              "windows": {"windows", "windows-vm"}, "linux": {"linux", "linux-vm"}}


def command(*args, timeout=20):
    try:
        result = subprocess.run(args, capture_output=True, timeout=timeout, check=False,
                                env={k: v for k, v in os.environ.items() if not k.upper().startswith("AWS_")})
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


def virtualbox(tool):
    for line in command(tool, "list", "vms").splitlines():
        match = re.fullmatch(r'"(.*)" \{([0-9a-fA-F-]+)\}', line)
        if not match or not UUID.fullmatch(match[2]):
            continue
        name, vm_id = match.groups()
        info = command(tool, "showvminfo", vm_id, "--machinereadable")
        properties = dict(re.findall(r'^(VMState|CfgFile)="(.*)"$', info, re.M))
        yield {"id": vm_id, "name": name, "state": properties.get("VMState", "unknown"),
               "path": properties.get("CfgFile")}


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
    vbox = executable("VBoxManage", "Oracle/VirtualBox/VBoxManage.exe")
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
    for provider, loader in (("virtualbox", lambda: virtualbox(vbox)), ("vmware", lambda: vmware(workstation, settings))):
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
        command(tool, "startvm", vm_id, "--type", "headless") if action == "start" else command(tool, "controlvm", vm_id, "acpipowerbutton")
    elif vm["provider"] == "vmware":
        command(tool, "-T", "ws", "start", vm_id, "nogui") if action == "start" else command(tool, "-T", "ws", "stop", vm_id, "soft")
    else:
        if not UUID.fullmatch(vm_id):
            raise EvidenceError("Invalid Hyper-V guest ID.")
        verb = "Start-VM" if action == "start" else "Stop-VM"
        command(tool, "-NoProfile", "-NonInteractive", "-Command",
                f"$ErrorActionPreference='Stop'; Get-VM -Id '{vm_id}' | {verb}")
    return "Action requested. Check status and guest readiness separately."


def wait_running(settings, role, timeout, log=print):
    deadline = time.monotonic() + timeout
    while True:
        vm = selected(settings, inventory(settings), role)
        if vm["state"].lower() == "running":
            return vm
        if vm["state"] in {"missing", "unbound", "unavailable", "ambiguous"} or time.monotonic() >= deadline:
            raise EvidenceError(f"{role}: {vm['state']}; running state was not verified.")
        log(f"Waiting for {role} | state={vm['state']} | remaining={max(0, int(deadline - time.monotonic()))}s")
        time.sleep(3)


def wait_ready(settings, role, timeout=60, services=False):
    from .validation import Management, SERVICES

    deadline = time.monotonic() + timeout
    wait_running(settings, role, timeout)
    if role != "management":
        wait_running(settings, "management", max(0, deadline - time.monotonic()))
    while True:
        try:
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
        except EvidenceError:
            pass
        if time.monotonic() >= deadline:
            raise EvidenceError(f"{role}: expected authorized guest readiness could not be verified.")
        print(f"Waiting for {role} guest readiness.")
        time.sleep(3)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("status", "plan-create", "start", "shutdown", "wait-running", "wait-ready", "wait-services"),
                        nargs="?", default="status")
    parser.add_argument("role", choices=ROLES, nargs="?")
    parser.add_argument("--config", type=Path, default=CONFIG)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args()
    try:
        settings = load_settings(args.config)
        if args.action in {"start", "shutdown", "wait-running", "wait-ready", "wait-services"}:
            if not args.role:
                raise EvidenceError("Select exactly one CS2 guest role.")
            if args.action == "wait-running":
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
