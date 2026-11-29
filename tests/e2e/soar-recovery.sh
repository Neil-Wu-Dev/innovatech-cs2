#!/usr/bin/env bash
set -euo pipefail
# Run on Management VM. Temporarily stop only the CS2 Shuffle backend.
[[ ${1:-} == --confirm-cs2-outage ]] || { echo 'Run with --confirm-cs2-outage to test the planned interruption.' >&2; exit 1; }
remote() { ssh -i "$HOME/.ssh/innovatech-cs2" ubuntu@soar.cs2.internal "cd /opt/innovatech-cs2/shuffle/deployment && sudo docker compose $1 backend"; }
probe() {
  curl -fsSG http://monitoring.cs2.internal:9090/api/v1/query \
    --data-urlencode 'query=probe_success{job="shuffle_health"}' |
    python3 -c 'import json,sys; r=json.load(sys.stdin)["data"]["result"]; print(r[0]["value"][1] if r else "missing")'
}
wait_probe() {
  for _ in {1..12}; do
    [[ "$(probe)" == "$1" ]] && return 0
    sleep 10
  done
  echo "Did not see probe_success=$1" >&2
  return 1
}
[[ "$(probe)" == 1 ]] || { echo 'Baseline probe must be healthy.' >&2; exit 1; }
trap 'remote start' EXIT
remote stop
wait_probe 0
printf 'Shuffle is down. Waiting 100 seconds for independent Grafana alert evaluation and routing.\n'
sleep 100
remote start
wait_probe 1
ssh -i "$HOME/.ssh/innovatech-cs2" ubuntu@soar.cs2.internal bash -s <<'BASH'
set -euo pipefail
cd /opt/innovatech-cs2/shuffle/deployment
id=$(sudo docker compose ps -q backend)
[[ -n "$id" ]]
pid=$(sudo docker inspect --format '{{.State.Pid}}' "$id")
previous=$(sudo docker inspect --format '{{.RestartCount}}' "$id")
[[ "$pid" =~ ^[0-9]+$ ]] && (( pid > 1 )) || exit 1
sudo kill -KILL "$pid"
for _ in {1..24}; do
  count=$(sudo docker inspect --format '{{.RestartCount}}' "$id")
  running=$(sudo docker inspect --format '{{.State.Running}}' "$id")
  if (( count > previous )) && [[ "$running" == true ]]; then
    printf 'Docker restarted the CS2 backend after process failure.\n'
    exit 0
  fi
  sleep 5
done
echo 'Docker did not automatically restart the backend.' >&2
exit 1
BASH
wait_probe 1
trap - EXIT
printf 'Shuffle recovered. Check Grafana Alert rules and the operations mailbox for firing/resolved evidence.\n'
