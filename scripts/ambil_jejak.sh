#!/bin/sh
# Salin eve.json dan alerts.jsonl lari respons terakhir dari volume Docker (hanya baca).
cd "$(dirname "$0")/.."
for v in aisoc_eve aisoc_state; do p=$(docker volume inspect -f '{{.Mountpoint}}' $v); ls -l "$p"; done
E=$(docker volume inspect -f '{{.Mountpoint}}' aisoc_eve); S=$(docker volume inspect -f '{{.Mountpoint}}' aisoc_state)
grep '"event_type":"flow"' "$E/eve.json" | grep '"dest_port":22,' | head -400 > results/run2/bukti/eve_ssh.jsonl
grep '"brute_force"' "$S/alerts.jsonl" | head -400 > results/run2/bukti/alert_ssh.jsonl
wc -l results/run2/bukti/*
