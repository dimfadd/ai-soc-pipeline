#!/bin/sh
# Demo terfokus respons otomatis tingkat tertinggi: serangan deras memicu SOAR
# memblokir sumber tanpa menunggu analis, lalu aturan firewall diperlihatkan aktif.
set -e
cd "$(dirname "$0")/.."
sed -i "s/^SOAR_MODE=.*/SOAR_MODE=enforce/" .env
docker compose up -d target sensor redis ingest inference attacker >/dev/null 2>&1
sleep 6
docker compose up -d --force-recreate correlator soar enforcer >/dev/null 2>&1
sleep 6
mark=$(date +%s.%N)
echo "== serangan deras (port scan beruntun)"
docker compose exec -T attacker sh -c 'for r in 1 2 3; do nmap -sT -T4 -p1-1024 172.30.0.10 >/dev/null 2>&1; done' || true
echo "== menunggu keputusan dan penegakan (15s)"; sleep 15
echo "== keputusan blokir OTOMATIS oleh playbook:"
docker compose exec -T ingest sh -c 'cat /state/audit.jsonl' | python3 -c "
import json,sys
for l in sys.stdin:
    d=json.loads(l)
    if d.get('event')=='decision' and d.get('action')=='block' and d.get('by')=='playbook':
        print('  score',d['score'],'alerts60s',d['alerts_60s'],'->',d['action'],'(',d['cls'],')'); break
else: print('  (tidak ada auto-block)')"
echo "== tindakan enforcer:"
docker compose exec -T ingest sh -c 'tail -3 /state/enforcer.jsonl'
echo "== aturan iptables AKTIF di namespace target (via enforcer):"
docker compose exec -T enforcer iptables -S INPUT
docker compose exec -T enforcer cat /state/enforcer.jsonl > results/enforcer_auto.jsonl 2>/dev/null || true
sed -i "s/^SOAR_MODE=.*/SOAR_MODE=monitor/" .env
echo "SELESAI demo $(date +%T)"
