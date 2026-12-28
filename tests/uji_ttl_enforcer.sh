#!/bin/sh
# Uji pelepasan blokir otomatis: iptables sungguhan, kontainer tanpa jaringan, TTL dipendekkan jadi 3 detik.
docker run --rm --network none --cap-add NET_ADMIN -v "$PWD/soar:/src:ro" aisoc-app:latest sh -c '
mkdir -p /app/soar /state; sed "s/\"block_ttl_seconds\": 600/\"block_ttl_seconds\": 3/" /src/policy.json > /app/soar/policy.json
: > /state/fw_queue.jsonl; python /src/enforcer.py & sleep 1
n() { iptables -S INPUT | grep -c DROP; }
q() { echo "{\"op\":\"$1\",\"ip\":\"$2\",\"alert_id\":\"$3\"}" >> /state/fw_queue.jsonl; }
q block 172.30.2.15 a1; q block 172.30.0.10 a2; sleep 1; echo "aktif sesudah blokir (harus 1): $(n)"
sleep 3; echo "aktif sesudah TTL (harus 0): $(n)"
q block 172.30.2.15 a3; sleep 1; echo "blokir ulang alamat sama (harus 1): $(n)"
q unblock 172.30.2.15 a3; sleep 1; echo "sesudah rollback (harus 0): $(n)"
sleep 3; cat /state/enforcer.jsonl'
