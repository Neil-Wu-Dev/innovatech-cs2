# CS2 Monitoring and SOAR verification

The existing Sandbox deployment workflow separates Terraform preview and approved apply from the `services` rollout. A preview prints the full human-readable plan and its approval SHA-256. Apply regenerates the plan with the same commit, checks the digest and project scope, and backs up the persistent state before applying. The service rollout reads existing state and uses pinned SSH only from its deployment path.

The Network stage prepares the pinned Management-to-EC2 SSH identity and WireGuard access. `bootstrap-soar` generates `shuffle.env` and `monitoring.env` in the Management VM's private configuration directory, initializes the Shuffle account, and reconciles its workflow and authenticated webhook. Subsequent runs reuse the protected settings. Keep the files at mode `0600` and preserve them with the stack volumes. The `services` stage repeats reconciliation, starts Monitoring, and provisions protected Grafana and Shuffle API headers. Use `ansible/playbooks/bootstrap.yml --limit cs2_clients` to deploy Alloy to the two local clients over WireGuard.

An approved Sandbox IAM administrator runs the existing permissions bootstrap in Managed mode before applying the first SNS plan. The bootstrap creates a topic-specific execution boundary and updates the deploy role. The SOAR runtime profile grants `sns:Publish` on the CS2 topic only.

```powershell
.\scripts\bootstrap-deploy-permissions.ps1 -Mode Managed -Apply
```

After the reviewed infrastructure apply, run `bootstrap-soar` and confirm the SNS subscription at `dashnotcrash@gmail.com` before running `services`. Repeat deployments reuse the subscription. Use `--controlled-alert` to authorize a real test notification. The test records the incident-specific SNS MessageId. Confirm receipt in the mailbox separately.
Use `--observe-dashboard` in an interactive run to open Grafana through the pinned Management SSH tunnel. Sign in to Grafana and confirm the rendered dashboard when prompted. The tunnel closes before guest shutdown.

```powershell
python -B tests/e2e/monitoring-soar/run.py --config D:\CS2-Script2\settings.json
```

The network and monitoring tests manage the same three guests and shut them down after each run. The controlled alert uses uniquely marked journal records on the two Ubuntu clients. The collector matches Loki records, Grafana's firing state, the Shuffle execution, and the incident's SNS publish result. Existing Windows collection and alert definitions remain available for additional Windows nodes.
