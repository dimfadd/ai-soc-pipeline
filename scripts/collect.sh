#!/bin/sh
# Fase pengumpulan data latih. Menyalakan sensor, ingestion, dan kolektor (tanpa
# inferensi), lalu menjalankan tiap jenis lalu lintas dengan label yang sesuai.
# Hasilnya disalin ke results/collect.jsonl untuk melatih model langsung.
set -e
cd "$(dirname "$0")/.."
RC="docker compose exec -T redis redis-cli"
AT="docker compose exec -T attacker"

echo "== menyalakan sensor dan ingestion (tanpa kolektor dulu)"
docker compose up -d target sensor redis ingest attacker
echo "== menunggu sensor dan ingestion siap (20s)"
sleep 20
# Bersihkan state sebelum kolektor dinyalakan, supaya kolektor membuka berkas baru.
docker compose exec -T ingest sh -c 'rm -f /state/collect.jsonl' || true
docker compose exec -T redis redis-cli del collect_label >/dev/null 2>&1 || true
docker compose up -d collector
sleep 3

label() { $RC set collect_label "$1" >/dev/null; }
# Tahan label dulu 12 detik supaya flow yang baru terbit Suricata (akibat jeda
# flow-timeout) tetap tertandai, baru label dihapus. Penting untuk serangan cepat.
clear() { sleep 12; $RC del collect_label >/dev/null; sleep 2; }

echo "== baseline benign (180s)"
label benign
$AT env DUR=180 python3 /lab/benign.py || true
clear

echo "== port scan"
label port_scan
$AT sh /lab/portscan.sh || true
clear

echo "== brute force"
label brute_force
$AT sh /lab/brute.sh || true
clear

echo "== http flood"
label http_flood
$AT env DUR=25 sh /lab/flood.sh || true
clear

echo "== menunggu flow terakhir diproses (10s)"
sleep 10
mkdir -p results
docker compose exec -T ingest cat /state/collect.jsonl > results/collect.jsonl
echo "== total flow terkumpul:"
wc -l < results/collect.jsonl
echo "== rincian per label:"
cut -d'"' -f4 results/collect.jsonl | sort | uniq -c
docker compose stop collector attacker >/dev/null
echo "SELESAI collect $(date +%T)"
