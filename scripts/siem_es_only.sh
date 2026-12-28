#!/bin/sh
cd "$(dirname "$0")/.."
docker compose -f compose.yml -f compose.siem.yml up -d elasticsearch >/dev/null 2>&1
echo "menunggu ES..."
for i in $(seq 1 30); do
  docker compose exec -T elasticsearch curl -s localhost:9200/_cluster/health 2>/dev/null | grep -q '"status":"yellow"\|"status":"green"' && { echo "ES sehat"; break; }
  sleep 5
done
sh scripts/siem_import.sh