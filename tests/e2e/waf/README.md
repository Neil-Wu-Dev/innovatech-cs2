# CS2 WAF evidence validator

This tool verifies the CS2 Sandbox API and observes its WAF response lifecycle. It uses Python 3.10+ and AWS CLI v2. No Python packages are required.

From the repository root, run:

```powershell
python tests/e2e/waf/run.py --observe
```

At the script's prompt, paste the complete three-line PowerShell block supplied by AWS Sandbox. Press Enter if the last line has no newline. The terminal echoes the pasted text.

```powershell
$Env:AWS_ACCESS_KEY_ID="..."
$Env:AWS_SECRET_ACCESS_KEY="..."
$Env:AWS_SESSION_TOKEN="..."
```

The script parses the block as text and validates the account with regional STS in `eu-west-1` before discovering AWS resources. If STS rejects the token or returns another account, the script prompts for a fresh block. Each invocation requires a new paste. Credentials stay in the script and the private environments of its AWS CLI subprocesses. Existing shell credentials, profiles, and credential files are excluded, and pasted values are never written to reports.

If `CS2_DEPLOY_ROOT` points to the deployment directory, the tool uses the existing Terraform output in its State file to identify the API. You may instead select the State with `--state PATH`. The State is read locally and never copied into a report. Without State, the tool searches for a unique regional CS2 REST API in the expected account. Both paths check the API and Stage project tags and the WebACL association before making the health request.

In live observation mode, use a dedicated test IPv4 egress. The baseline uses a benign GET and checks that the IPv4 source has no existing block or lease. The tool then watches for a new WAF detection for that source, up to 120 seconds by default (`--detection-timeout`). If it observes a detection, it polls the IP Set, verifies the lease, and uses benign GETs to check the dynamic block and service recovery after removal. Live observation depends on an independently occurring detection. The tool sends only benign probes.

For historical review, replace `--observe` with `--request-id REQUEST_ID --start UTC_TIMESTAMP --end UTC_TIMESTAMP`. Use ISO 8601 timestamps with an explicit UTC offset and a window of at most 15 minutes. The request ID is matched exactly against existing WAF logs.

## AWS access

- Read the CS2 REST API and its `cs2` Stage (`apigateway:GET`). API listing is needed only for discovery without State.
- Read the Stage's WAF association and WebACL (`wafv2:GetWebACLForResource`, `wafv2:GetWebACL`) and its CS2 IP Set (`wafv2:GetIPSet`).
- Read the CS2 WAF and three CS2 Lambda log groups (`logs:FilterLogEvents`) for incident review.
- Read the CS2 EventBridge rule targets (`events:ListTargetsByRule`) and the selected CS2 Scheduler lease (`scheduler:GetSchedule`).

Use the existing authorized Sandbox identity. There are no IAM, infrastructure, Lambda invocation, scheduler mutation, or IP Set mutation operations.

## Reading evidence

The final terminal summary prints absolute paths for the run, HTML report, and Markdown summary. Each run has a UTC timestamp and unique ID under `test-artifacts/waf-e2e/`. Use the separate JSON files for detailed evidence and `execution.log` for component and result messages. Evidence uses selected fields such as timestamps, rule identifiers, request IDs, and incident client IPs. Raw HTTP bodies, headers, query strings, credential errors, and complete log messages are excluded. Review IP addresses and other identifiers before sharing the reports.

- A matching WAF log can prove detection and logging for the selected request. The managed SQLi rule uses Count, while `TemporaryIPv4Block` can terminate a request.
- Lambda messages contain aggregate outcomes without the WAF event ID. EventBridge target configuration and the scheduler lease do not prove incident-specific delivery. Live removal alone cannot distinguish the one-shot callback from reconciliation or another actor.
- Independent-client access remains unverified. Live recovery requires both a healthy response and an exact WAF log match from the baseline source. An incomplete run exits with status 1 even when the baseline succeeds.
- On timeout or interruption, the report shows the last observed IP Set membership and its timestamp when a sample exists. If the last observation is blocked, review the lease and wait for expiration. Treat an old sample as historical evidence.

Local regression tests use mock responses. They do not produce AWS acceptance evidence:

```powershell
python -m unittest discover -s tests/e2e/waf -v
```
