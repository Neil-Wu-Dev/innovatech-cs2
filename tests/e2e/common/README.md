# CS2 Infrastructure Validation

Run each entry point from the repository root.

```powershell
python tests/e2e/waf/run.py --observe
python tests/e2e/network/run.py
python tests/e2e/monitoring-soar/run.py
```

Python 3.10+ and AWS CLI v2 are required. The network and monitoring tools also use the existing OpenSSH client and a Management VM with WireGuard, curl, and Ansible. Paste the AWS Sandbox PowerShell credential block when prompted. All three applications share the regional STS account check and the per-run report writer.

## Guest binding

Use the [settings template](settings.example.json) in the ignored `tests/e2e/.local/settings.json` or pass `--config PATH`. Bind each role to the confirmed provider and VM ID. Use the VM UUID for VirtualBox and Hyper-V or the existing absolute VMX path for VMware. Supply the Management VM's authorized SSH target, verified known-hosts file, SHA-256 hash of its machine ID, and the path to its existing Ansible inventory. The optional SSH identity file refers to an existing local key. Use the Management VM's configured Ansible vault and certificate trust for WinRM. The template contains no credentials.

Inspect inventory and a read-only creation plan:

```powershell
python -m tests.e2e.common.vm status
python -m tests.e2e.common.vm plan-create
python tests/e2e/network/run.py --inventory-only
python tests/e2e/monitoring-soar/run.py --inventory-only
```

Guests are reused at their current storage path. The creation plan places prospective new guests under the repository's sibling `innovatech-cs2-vms` directory. It requires a verified hypervisor, installation media, licensing, and the approved CS2 network configuration before provisioning. WSL inventory is informational and its distributions do not substitute for the three guests.

The test applications leave guest power state alone. An explicitly bound guest can be managed separately:

```powershell
python -m tests.e2e.common.vm start management --execute
python -m tests.e2e.common.vm wait-ready management
python -m tests.e2e.common.vm wait-services management
python -m tests.e2e.common.vm shutdown management --execute
```

`wait-running` checks hypervisor state. `wait-ready` also verifies the pinned Management SSH identity or reads OS facts through the approved guest inventory. `wait-services management` checks the configured private endpoints through WireGuard from the Management VM. Shutdown requests use the hypervisor's graceful operation.

## Evidence and known limits

The independent archives are under `test-artifacts/waf-e2e`, `test-artifacts/network-e2e` and `test-artifacts/monitoring-soar-e2e`. Open the absolute HTML path printed at completion. Results with unmet prerequisites or insufficient evidence exit nonzero. Application evidence selects known metadata and avoids raw credentials, WireGuard keys, and log messages.

The network module checks AWS instances, the Management VPN path, active Gateway routes, private readiness endpoints, and guest OS identities. Independently authorized deny-path evidence is required for complete segmentation and public exposure acceptance. The monitoring module checks Alloy service state and configuration digests, fresh host metrics, recent guest logs, and live Grafana data when an approved read path is available. Grafana rendering requires a separate UI observation.

The deployed Windows input selects Security event 4625 and the Linux input selects SSH journal messages. Existing security fixtures can trigger actual alerts and notifications. The runner records observable alerts and responder metrics. An isolated correlated event source and incident-level access are required to verify delivery, execution, notification, and incident recording. Recent logs and aggregate counts do not prove those outcomes.

Offline regression commands:

```powershell
python -B -m unittest discover -s tests/e2e/waf -v
python -B -m unittest tests.e2e.common.test_validation -v
```
