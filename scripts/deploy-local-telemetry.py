"""Deploy and verify local CS2 telemetry independently of E2E tests."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tests.e2e.common.vm import (
    ROLES, load_settings, inventory,
    selected, shutdown_bound_guest
)
from tests.e2e.common.validation import (
    Management, EvidenceError, lock_guests,
    start_bound_guests
)


class DeploymentLog:
    def log(self, message, *args):
        print(message, flush=True)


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
             '-e cs2_monitoring_target=10.72.10.10 -e cs2_alloy_autostart=true')
    try:
        subprocess.run([*mgmt.args, "bash -c " + shlex.quote(shell)], input=buffer.getvalue(),
                       check=True, timeout=900)
    except (OSError, subprocess.SubprocessError) as exc:
        raise EvidenceError("Local telemetry rollout did not complete.") from exc
    run.log("Both local clients reconciled with the checked-in Alloy role.")


def verify(settings):
    mgmt = Management(settings)

    defaults = (
        ROOT / "ansible/roles/linux_alloy/defaults/main.yml"
    ).read_text(encoding="utf-8")

    version = re.search(
        r'alloy_version:\s*["\']?([0-9.]+)',
        defaults
    ).group(1)

    template = (
        ROOT / "monitoring/alloy/linux/config.alloy.j2"
    ).read_text(encoding="utf-8")

    for role in ("client-1", "client-2"):
        result = mgmt._client(
            role,
            "ansible.builtin.command",
            json.dumps({"argv": [
                "dpkg-query", "-W",
                "-f=${db:Status-Status} ${Version}",
                "alloy"
            ]})
        )

        if result.get("stdout", "").strip() != "installed " + version + "-1":
            raise RuntimeError(role + ": Alloy version mismatch")

        if mgmt.guest(role, alloy=True)["status"].strip() != "active":
            raise RuntimeError(role + ": Alloy not active")

        enabled = mgmt._client(
            role,
            "ansible.builtin.command",
            "systemctl is-enabled alloy"
        )

        if enabled.get("stdout", "").strip() != "enabled":
            raise RuntimeError(role + ": Alloy autostart not enabled")

        expected = template.replace(
            "{{ inventory_hostname }}", role
        ).replace(
            "{{ cs2_monitoring_target }}", "10.72.10.10"
        )

        digests = {
            hashlib.sha256(
                expected.replace("\n", ending).encode("utf-8")
            ).hexdigest()
            for ending in ("\n", "\r\n")
        }

        if mgmt.guest(role, alloy_config=True) not in digests:
            raise RuntimeError(role + ": Alloy configuration mismatch")

        print(role + ": VERSION / SERVICE / AUTOSTART / CONFIG PASS")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, required=True)
    args = parser.parse_args()

    settings = load_settings(args.config)
    lock = lock_guests(settings, args.config)
    log = DeploymentLog()
    managed = []
    errors = []

    try:
        providers = inventory(settings)
        guests = {
            role: selected(settings, providers, role)
            for role in ROLES
        }

        if any("provider" not in guests[role] for role in ROLES):
            raise RuntimeError("Unverified local VM bindings.")

        managed = list(reversed(ROLES))

        start_bound_guests(settings, guests, log)
        deploy_local_telemetry(settings, log)
        verify(settings)

    finally:
        try:
            for role in managed:
                try:
                    shutdown_bound_guest(settings, role)
                    print(role + ": SHUTDOWN PASS")
                except Exception as exc:
                    errors.append(role + ": " + str(exc))
        finally:
            lock.close()

        if errors:
            raise RuntimeError("Cleanup incomplete: " + "; ".join(errors))

    print("LOCAL ALLOY DEPLOYMENT AND VERIFICATION PASSED")


if __name__ == "__main__":
    main()
