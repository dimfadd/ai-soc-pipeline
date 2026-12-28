#!/bin/sh
cd "$(dirname "$0")/.."
echo "=== antarmuka target (iface ip):"
docker compose exec -T target ip -o -4 addr show
echo "=== suricata proses + isi /eve:"
docker compose exec -T sensor sh -c 'pgrep -c suricata; ls -la /eve/'
echo "=== picu trafik uji:"
docker compose exec -T attacker sh -c 'nmap -sT -T4 -p1-200 172.30.0.10 >/dev/null 2>&1 && echo nmap_ok; curl -s -o /dev/null http://172.30.0.10/f8.bin && echo curl_ok'
sleep 12
echo "=== eve.json:"
docker compose exec -T sensor sh -c 'test -f /eve/eve.json && wc -l /eve/eve.json && echo "event_type flow:" && grep -c "\"event_type\":\"flow\"" /eve/eve.json || echo "eve.json tidak ada"'
echo "=== contoh flow terakhir:"
docker compose exec -T sensor sh -c 'tail -1 /eve/eve.json 2>/dev/null | head -c 500'
echo
echo "=== panjang stream flows:"
docker compose exec -T redis redis-cli xlen flows
echo "=== log ingest (10 baris):"
docker compose logs --tail 10 ingest 2>&1 | tail -12
echo "=== log sensor (8 baris):"
docker compose logs --tail 8 sensor 2>&1 | tail -10
