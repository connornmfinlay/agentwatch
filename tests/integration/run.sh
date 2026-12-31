#!/bin/bash
# Start real monitoring servers in Docker, send agent activity through agentwatch, and ask each server what arrived.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
export AGENTWATCH_WORK=$work
names=(awit-prom awit-loki awit-otel awit-es)
cleanup() {
  local code=$?
  if [ "$code" != 0 ]; then for n in "${names[@]}"; do echo "--- $n"; docker logs --tail 15 "$n" 2>&1 || true; done; fi
  docker rm -f "${names[@]}" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

{ echo 'global: {scrape_interval: 2s, evaluation_interval: 2s}'
  echo 'rule_files: [/etc/prometheus/alerts.yml]'
  echo 'scrape_configs:'
  sed 's/^/  /' integrations/prometheus/scrape.yml; } > "$work/prom.yml"
chmod 755 "$work"; chmod 644 "$work/prom.yml"

docker run -d --name awit-prom --network host -v "$work/prom.yml:/etc/prometheus/prometheus.yml:ro" \
  -v "$PWD/integrations/prometheus/alerts.yml:/etc/prometheus/alerts.yml:ro" prom/prometheus:v3.17.0 \
  --config.file=/etc/prometheus/prometheus.yml --web.listen-address=127.0.0.1:19090 >/dev/null
docker run -d --name awit-loki -p 127.0.0.1:13100:3100 grafana/loki:3.7.11 >/dev/null
docker run -d --name awit-otel -p 127.0.0.1:14318:4318 \
  -v "$PWD/integrations/otel/collector.yml:/etc/otelcol-contrib/config.yaml:ro" otel/opentelemetry-collector-contrib:0.167.0 >/dev/null
docker run -d --name awit-es -m 1500m -p 127.0.0.1:19200:9200 -e discovery.type=single-node -e xpack.security.enabled=false \
  -e "ES_JAVA_OPTS=-Xms512m -Xmx512m" docker.elastic.co/elasticsearch/elasticsearch:9.2.2 >/dev/null

docker exec awit-prom promtool check rules /etc/prometheus/alerts.yml
python3 tests/integration/check.py
