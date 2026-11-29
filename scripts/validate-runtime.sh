#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

docker run --rm --entrypoint /bin/promtool   -v "$root/monitoring/prometheus/prometheus.yml:/etc/prometheus/prometheus.yml:ro"   prom/prometheus:v3.5.1 check config /etc/prometheus/prometheus.yml
docker run --rm --entrypoint /usr/bin/loki   -v "$root/monitoring/loki/loki.yml:/etc/loki/cs2.yml:ro"   grafana/loki:3.5.8 -config.file=/etc/loki/cs2.yml -verify-config
docker run --rm --entrypoint /bin/blackbox_exporter   -v "$root/monitoring/prometheus/blackbox.yml:/config/blackbox.yml:ro"   prom/blackbox-exporter:v0.27.0 --config.file=/config/blackbox.yml --config.check
alloy_tmp=$(mktemp -d)
trap 'rm -f "$alloy_tmp/config.alloy"; rmdir "$alloy_tmp"' EXIT
sed -e 's/{{ inventory_hostname }}/linux-ci/g' -e 's/{{ cs2_monitoring_target }}/10.72.10.10/g'   monitoring/alloy/linux/config.alloy.j2 > "$alloy_tmp/config.alloy"
docker run --rm -v "$alloy_tmp/config.alloy:/etc/alloy/config.alloy:ro"   grafana/alloy:v1.11.3 validate /etc/alloy/config.alloy
docker compose --env-file shuffle/deployment/.env.example -f shuffle/deployment/compose.yml build responder
