#!/bin/sh
# Salin event flow mentah Suricata dan audit SOAR dari volume (baca saja) ke results/.
cd "$(dirname "$0")/.."
docker run --rm --network none -v aisoc_eve:/eve:ro --entrypoint sh aisoc-app -c 'ls -la /eve >&2; grep -h "\"event_type\":\"flow\"" /eve/eve.json' > results/eve_flow.jsonl
docker run --rm --network none -v aisoc_state:/state:ro --entrypoint sh aisoc-app -c 'ls -la /state >&2; tail -n 8000 /state/audit.jsonl' > results/audit_auto.jsonl
wc -l results/eve_flow.jsonl results/audit_auto.jsonl
