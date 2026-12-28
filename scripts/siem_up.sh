#!/bin/sh
cd "$(dirname "$0")/.."
docker compose stop >/dev/null 2>&1
echo "stack inti dihentikan"
docker compose -f compose.yml -f compose.siem.yml up -d elasticsearch kibana >/dev/null 2>&1
echo "menunggu Elasticsearch sehat..."
for i in $(seq 1 40); do
  h=$(docker compose exec -T elasticsearch curl -s localhost:9200/_cluster/health 2>/dev/null)
  echo "$h" | grep -q '"status":"yellow"\|"status":"green"' && { echo "ES sehat"; echo "$h"; break; }
  sleep 6
done
echo "status kontainer:"
docker compose ps --format '{{.Name}} {{.Status}}' | grep -E 'elastic|kibana'
free -m | head -2