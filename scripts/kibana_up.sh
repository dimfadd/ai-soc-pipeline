#!/bin/sh
cd "$(dirname "$0")/.."
# Nyalakan Kibana tanpa menyentuh Elasticsearch yang sudah berjalan.
docker compose -f compose.yml -f compose.siem.yml up -d --no-recreate kibana >/dev/null 2>&1
echo "menunggu Kibana siap (bisa 1-2 menit)..."
for i in $(seq 1 40); do
  s=$(docker compose exec -T kibana curl -s localhost:5601/api/status 2>/dev/null)
  echo "$s" | grep -q '"level":"available"' && { echo "Kibana siap"; break; }
  echo "$s" | grep -q '"overall"' && echo "  ...kibana naik"
  sleep 6
done
echo "== buat data view aisoc-alerts"
docker compose exec -T kibana curl -s -XPOST localhost:5601/api/data_views/data_view \
  -H 'kbn-xsrf: true' -H 'content-type:application/json' --data-binary @- <<'JSON' | head -c 200
{"data_view":{"title":"aisoc-alerts","name":"AI SOC Alerts","timeFieldName":"@timestamp"}}
JSON
echo
echo "== status:"
docker compose ps --format '{{.Name}} {{.Status}}' | grep -E 'elastic|kibana'