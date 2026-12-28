#!/bin/sh
# Fase evaluasi, dua bagian.
# Bagian A (mode pantau): semua lalu lintas dijalankan tanpa pemblokiran nyata, agar
#   tiap fase mengalir utuh. Dari sini metrik deteksi, MTTD, dan uji evasion dihitung.
# Bagian B (mode enforce): satu serangan diulang dengan pemblokiran aktif untuk
#   memperlihatkan respons bertingkat, MTTR, serta persetujuan analis dan rollback.
set -e
cd "$(dirname "$0")/.."
RC="docker compose exec -T redis redis-cli"
AT="docker compose exec -T attacker"
TL=results/eval_timeline.json
mkdir -p results
test -f models/v2/meta.json || { echo "models/v2 belum ada, latih dulu"; exit 1; }

setmode() { sed -i "s/^SOAR_MODE=.*/SOAR_MODE=$1/" .env; }
copyout() { docker compose exec -T ingest cat /state/$1 > results/$2 2>/dev/null || echo "($1 kosong)"; }

echo "== Bagian A: mode pantau"
setmode monitor
# Nyalakan infrastruktur dulu, bersihkan state, baru nyalakan komponen penulis
# (correlator, soar, enforcer) supaya berkas bukti dibuka dalam keadaan bersih.
docker compose up -d target sensor redis ingest inference attacker
echo "== menunggu model dan sensor siap (25s)"
sleep 25
docker compose exec -T ingest sh -c 'rm -f /state/scored.jsonl /state/alerts.jsonl /state/audit.jsonl /state/enforcer.jsonl /state/fw_queue.jsonl' || true
docker compose exec -T inference python -c "import urllib.request;print('inference',urllib.request.urlopen('http://localhost:8000/health').read().decode())" || true
docker compose up -d correlator soar enforcer
sleep 5

echo "[" > $TL
# Jendela fase mencakup 12 detik jeda drain supaya flow yang telat terbit Suricata
# tetap masuk fase yang benar saat metrik dihitung.
phase() { name=$1; shift; st=$(date +%s.%N); echo "-- $name $(date +%T)"; "$@" || true; sleep 12; en=$(date +%s.%N); printf '  {"phase":"%s","start":%s,"end":%s},\n' "$name" "$st" "$en" >> $TL; sleep 30; }
phase benign            $AT env DUR=60 python3 /lab/benign.py
phase port_scan         $AT sh /lab/portscan.sh
phase brute_force       $AT sh /lab/brute.sh
phase http_flood        $AT env DUR=25 sh /lab/flood.sh
phase evasion_slow_scan $AT sh /lab/slow_scan.sh
phase evasion_slow_brute $AT sh /lab/slow_brute.sh
printf '  {"phase":"end","start":%s,"end":%s}\n]\n' "$(date +%s.%N)" "$(date +%s.%N)" >> $TL
echo "== menunggu pemrosesan (12s)"; sleep 12
copyout scored.jsonl scored.jsonl
copyout alerts.jsonl alerts.jsonl
copyout audit.jsonl audit_monitor.jsonl
echo "flow tercatat (A):"; wc -l < results/scored.jsonl

echo "== Bagian B: mode enforce (ulang port scan)"
setmode enforce
docker compose up -d soar enforcer   # muat ulang dengan mode baru
sleep 6
bstart=$(date +%s.%N)
$AT sh /lab/portscan.sh || true
sleep 8
printf '{"enforce_portscan_start":%s}\n' "$bstart" > results/enforce_timeline.json
copyout enforcer.jsonl enforcer.jsonl
copyout audit.jsonl audit.jsonl

echo "== uji persetujuan analis dan rollback (jika ada yang eskalasi)"
TOK=$(grep '^SOAR_TOKEN=' .env | cut -d= -f2-)
docker compose exec -T soar python - "$TOK" <<'PY' || true
import sys,urllib.request,json,time
tok=sys.argv[1]
def req(path,body=None):
    h={'x-soar-token':tok}; data=None
    if body is not None: data=json.dumps(body).encode(); h['content-type']='application/json'
    return json.load(urllib.request.urlopen(urllib.request.Request('http://localhost:8100'+path,data=data,headers=h,method='POST' if data else 'GET')))
pend=req('/pending')
print('jumlah menunggu persetujuan:',len(pend))
if pend:
    aid=pend[0]['alert_id']
    print('persetujuan:',req('/pending/%s'%aid,{'approve':True,'analyst':'analis-uji'}))
    time.sleep(2)
    print('rollback:',req('/rollback/%s'%aid,{'approve':False,'analyst':'analis-uji'}))
PY
copyout enforcer.jsonl enforcer.jsonl
copyout audit.jsonl audit.jsonl
echo "== aturan firewall di target:"
docker compose exec -T target iptables -S INPUT | tee results/iptables_target.txt | head
setmode monitor   # kembalikan default aman
echo "SELESAI eval $(date +%T)"
