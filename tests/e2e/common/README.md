# CS2 Infrastructure Validation

Run each entry point from the repository root.

```powershell
python tests/e2e/waf/run.py --observe
python tests/e2e/network/run.py
python tests/e2e/monitoring-soar/run.py
```

Python 3.10+ and AWS CLI v2 are required. The network and monitoring tools also use the existing OpenSSH client and a Management VM with WireGuard, curl, and Ansible. Paste the AWS Sandbox PowerShell credential block when prompted. All three applications share the regional STS account check and the per-run report writer.

## Guest binding

Use the [settings template](settings.example.json) in the ignored `tests/e2e/.local/settings.json` or pass `--config PATH`. Bind Management, Client 1 and Client 2 to their VM IDs. Supply the Management VM's SSH target and port, verified known-hosts file, SHA-256 hash of its machine ID, and the path to its Ansible inventory. Bind the clients to `10.73.0.2` and `10.73.0.3` in that inventory and pin their SSH host keys on Management. For a non-default VirtualBox installation, set the executable and isolated registry paths in `virtualbox`.

Inspect inventory and a read-only creation plan:

```powershell
python -m tests.e2e.common.vm status
python -m tests.e2e.common.vm bind --execute
python -m tests.e2e.common.vm plan-create
python tests/e2e/network/run.py --inventory-only
python tests/e2e/monitoring-soar/run.py --inventory-only
```

Guests are reused at their current storage path. Automatic binding requires a unique VM with an explicit CS2 name. A missing guest can be imported from an approved single-guest VirtualBox appliance using `python -m tests.e2e.common.vm create ROLE --ova PATH --sha256 HASH --execute`. It must have an approved guest setup and license. Copies are placed under the repository's sibling `innovatech-cs2-vms` directory. WSL inventory is informational and its distributions do not substitute for the three guests.

Network and Monitoring start the three explicitly bound guests, start their provisioned local WireGuard interfaces, and gracefully shut down the guests at the end of the run. The inventory-only option leaves guest power state alone:

```powershell
python tests/e2e/network/run.py --start-vms
```

An explicitly bound guest can be managed separately:

```powershell
python -m tests.e2e.common.vm start management --execute
python -m tests.e2e.common.vm wait-ready management
python -m tests.e2e.common.vm wait-services management
python -m tests.e2e.common.vm shutdown management --execute
```

`wait-running` checks hypervisor state. `wait-ready` also verifies the pinned Management SSH identity or reads OS facts through the approved guest inventory. `wait-services management` checks the configured private endpoints through WireGuard from the Management VM. Shutdown requests use the hypervisor's graceful operation.

## Evidence and known limits

The independent archives are under `test-artifacts/waf-e2e`, `test-artifacts/network-e2e` and `test-artifacts/monitoring-soar-e2e`. Open the absolute HTML path printed at completion. Results with unmet prerequisites or insufficient evidence exit nonzero. Application evidence selects known metadata and avoids raw credentials, WireGuard keys, and log messages.

The network module checks AWS instances, the Management VPN path, active Gateway routes, private readiness endpoints, and three Ubuntu 24.04 guest identities. Ansible must reach both clients over WireGuard. The public-side verification uses the verified CS2 Gateway's public address and only the four configured private service ports. It runs from the Windows hypervisor host's physical network interface and requires successful TCP 22 as a positive control before interpreting denials. The monitoring module checks Alloy service state and configuration digests, fresh host metrics, recent guest logs, and live Grafana data when an approved read path is available. Grafana rendering requires a separate UI observation.

The Ubuntu clients use the Linux Alloy input for SSH journal messages. Existing security fixtures can trigger actual alerts and notifications. The runner records observable alerts and responder metrics. An isolated correlated event source and incident-level access are required to verify delivery, execution, notification, and incident recording.

Offline regression commands:

```powershell
python -B -m unittest discover -s tests/e2e/waf -v
python -B -m unittest tests.e2e.common.test_validation -v
```
