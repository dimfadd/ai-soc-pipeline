#!/bin/sh
cd "$(dirname "$0")/.."
F="-f compose.yml -f compose.siem.yml"
docker compose $F up -d elasticsearch kibana >/dev/null 2>&1
echo "menunggu ES sehat..."
for i in $(seq 1 30); do
  docker exec aisoc-elasticsearch-1 curl -s localhost:9200/_cluster/health 2>/dev/null | grep -q '"status":"yellow"\|"status":"green"' && { echo "ES sehat"; break; }
  sleep 5
done
echo "jumlah alert terindeks:"
docker exec aisoc-elasticsearch-1 curl -s localhost:9200/aisoc-alerts/_count 2>/dev/null
echo
echo "menunggu Kibana siap..."
for i in $(seq 1 40); do
  docker exec aisoc-kibana-1 curl -s localhost:5601/api/status 2>/dev/null | grep -q '"level":"available"' && { echo "Kibana siap"; break; }
  sleep 6
done
echo "port terpublikasi:"
docker port aisoc-kibana-1
docker port aisoc-elasticsearch-1