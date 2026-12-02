#!/usr/bin/env bash
set -euo pipefail
sudo -n wg show wg0 latest-handshakes
for check in monitoring:10.72.10.10 soar:10.72.20.10 gateway:10.72.0.10; do
  name=${check%:*}
  expected=${check#*:}
  [[ "$(dig @10.73.0.1 +timeout=4 +tries=1 +short "$name.cs2.internal" A)" == "$expected" ]]
  getent ahostsv4 "$name.cs2.internal"
done
for endpoint in \
  http://monitoring.cs2.internal:3000/api/health \
  http://monitoring.cs2.internal:3100/ready \
  http://monitoring.cs2.internal:9090/-/ready \
  http://soar.cs2.internal:3001/api/v1/checkusers; do
  curl --fail --show-error --silent --max-time 10 "$endpoint"
  printf '\n'
done
curl -fsSG 'http://monitoring.cs2.internal:9090/api/v1/query' --data-urlencode 'query=probe_success{job="shuffle_health"}'
