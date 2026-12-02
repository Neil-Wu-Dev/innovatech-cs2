# CS2 Monitoring and SOAR verification

The existing Sandbox deployment workflow separates Terraform preview and approved apply from the `services` rollout. A preview prints the full human-readable plan and its approval SHA-256. Apply regenerates the plan with the same commit, checks the digest and project scope, and backs up the persistent state before applying. The service rollout reads existing state and uses pinned SSH only from its deployment path.

The network stage generates a separate Management-to-EC2 SSH identity on the Management VM and enrolls only its public key using the original runner EC2 identity. Gateway private WireGuard keys remain on the Gateway. The Management VM needs protected `hosts.yml`, `monitoring.env` and `shuffle.env` under `~/.config/innovatech-cs2`; use the existing inventory and Compose examples. Keep the Management-generated deployment key at `~/.ssh/innovatech-cs2` and all protected files at mode `0600`. The deployment virtual environment needs the collections in `ansible/requirements.yml` and rsync. For an empty Shuffle instance, the approved `bootstrap-soar` stage exposes the private setup endpoint before Grafana is started. Initialize the application account, register its dedicated private CS2 workflow and webhook, and store their IDs, API token, responder token and SMTP settings in the protected inputs. The `services` rollout checks the workflow and reconciles its locally managed HTTP action before starting Grafana. Use the existing `ansible/playbooks/bootstrap.yml` playbook with `--limit cs2_clients` to deploy the same Linux Alloy template to both local clients over WireGuard.

Initialize the protected settings using real external credentials (not test placeholders) and a chosen Grafana admin password, before the first `bootstrap-soar` rollout:

```powershell
python -B tests/e2e/network/configure-vpn.py --resource-root D:\CS2-Script2 --configure-services bootstrap
```

After the private Shuffle account, workflow and webhook are initialized, use `--configure-services final` to store the actual IDs and API key. The `services` rollout validates protected settings, reconciles the workflow, and provisions a Grafana Viewer token and protected API read headers. The test discovers the workflow ID and default header paths from these files. Use `--controlled-alert` only to authorize the real configured notification. Browser rendering still requires live observation.
Use `--observe-dashboard` in an interactive run to open Grafana through the pinned Management SSH tunnel. Sign in to Grafana and confirm the rendered dashboard when prompted. The tunnel closes before guest shutdown.

```powershell
python -B tests/e2e/monitoring-soar/run.py --config D:\CS2-Script2\settings.json
```

The network and monitoring tests manage the same three guests and shut them down after each run. The controlled alert uses uniquely marked journal records on the two Ubuntu clients. The collector looks for exact Loki records, Grafana's matching firing state, the linked Shuffle execution, and the responder's matching incident and SMTP acceptance. Dashboard rendering still requires live UI observation. Existing Windows collection and alert definitions remain available for Windows nodes outside the three Ubuntu guests.
