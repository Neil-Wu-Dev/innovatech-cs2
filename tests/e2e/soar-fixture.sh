#!/usr/bin/env bash
set -euo pipefail
: "${CS2_SHUFFLE_WEBHOOK:?Export the private Shuffle webhook URL first}"
root=$(cd -- "$(dirname -- "$0")/../.." && pwd)
expected_prefix=http://10.72.20.10:3001/api/v1/hooks/
[[ "$CS2_SHUFFLE_WEBHOOK" == "$expected_prefix"* ]] || { echo 'Expected CS2 private webhook URL.' >&2; exit 1; }
python3 - "$root/tests/integration/grafana-firing.json" <<'PY' |
import datetime
import json
import sys
with open(sys.argv[1], encoding="utf-8") as file:
    payload = json.load(file)
payload["alerts"][0]["startsAt"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
print(json.dumps(payload))
PY
  curl -fsS --max-time 20 -H 'Content-Type: application/json' --data-binary @- "$CS2_SHUFFLE_WEBHOOK"
printf '\nCheck Shuffle Runs, the sent administrator email, and the cs2-soar incident metrics.\n'
