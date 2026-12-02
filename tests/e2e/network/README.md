# CS2 Script 2

The three local guests run Ubuntu 24.04 on VirtualBox. Management uses `10.73.0.4`, Client 1 uses `10.73.0.2`, and Client 2 uses `10.73.0.3`. Their persistent, individual WireGuard peers connect to the existing CS2 Gateway. Management runs Ansible over SSH with pinned host keys. The Windows host uses its physical uplink for the independent public-exposure checks.

## Run and inspect

From the repository root, use the existing bindings. The full command prompts for temporary AWS Sandbox credentials.

```powershell
python -B tests/e2e/network/run.py --config D:\CS2-Script2\settings.json
python -B tests/e2e/network/run.py --config D:\CS2-Script2\settings.json --start-vms
python -B tests/e2e/network/run.py --config D:\CS2-Script2\settings.json --inventory-only
```

Script 2 reports under `test-artifacts/network-e2e`. Full acceptance requires all twelve checks to pass, including the Gateway handshake, private services, SSH management, segmentation, and the independent public exposure checks.

Provisioning and verification are separate. The existing Sandbox deployment workflow has a network mode which bootstraps the Gateway, provisions the Management peer and verifies private Ansible access before services are installed. The deployment path configures the AWS Gateway and private services. Install the three local peer configurations using `configure-vpn.py` and the deployment-verified Gateway public key and address. The installer uses the existing per-guest keys and pinned loopback SSH. Script 2 starts the installed local WireGuard interfaces on demand, makes read-only AWS API calls, and closes all three guests after success, failure, or interruption.

## Initial deployment access

Run this once from the existing administrator Windows terminal to prepare the dedicated runner-to-Management key pair and known-host pins, enroll its public key only, verify actual Network Service login, and shut down the Management VM if started by the operation:

```powershell
python -B tests/e2e/network/configure-vpn.py --resource-root D:\CS2-Script2 --prepare-access
```

The existing deployment workflow's `network`, `bootstrap-soar` and `services` modes require the bound Management VM to be running on the operator's VirtualBox session. Start it using the existing VM command before dispatch, and shut it down when the run finishes. The deployment stops its Management VPN if it started it; tests subsequently start all three guests and stop them on completion. The original runner EC2 private key is never copied.

## Resource lifecycle and rollback

`D:\CS2-Script2\manifest.json` records the source image SHA-256, three VM UUIDs, virtual disks, and loopback SSH forwards. The isolated VirtualBox registry is `D:\CS2-Script2\virtualbox`. Guest disks and serial logs are stored under `D:\CS2-Script2\machines`.

Start or gracefully shut down each bound Ubuntu guest through the common VM command.

```powershell
python -B -m tests.e2e.common.vm status --config D:\CS2-Script2\settings.json
python -B -m tests.e2e.common.vm start client-1 --config D:\CS2-Script2\settings.json --execute
python -B -m tests.e2e.common.vm shutdown client-1 --config D:\CS2-Script2\settings.json --execute
```

`Initialize-LocalGuests.ps1` generates the per-guest NoCloud seed ISO and starts a manifest-bound guest. This Ubuntu Minimal image boots with a VirtioSCSI system disk and seed DVD. Existing guests keep their disks, cloud-init identities, and recorded SSH keys between starts.

After gracefully shutting down all three guests, `Unregister-LocalGuests.ps1` inspects the exact manifest UUIDs, configuration paths, and power state. It previews by default. `-Execute` unregisters the verified guests and preserves their files for recovery. To restore a registration, set `VBOX_USER_HOME` to `D:\CS2-Script2\virtualbox` and run `D:\VirtualBox\VBoxManage.exe registervm` with the corresponding recorded `.vbox` path.
